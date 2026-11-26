"""WebAuthn passkeys: fixed RP/origin, verified users, single-use browser challenges."""
import hashlib,json,os,secrets,uuid
from datetime import datetime,timedelta
from urllib.parse import urlsplit
from fastapi import APIRouter,Depends,HTTPException,Request
from fastapi.responses import JSONResponse,RedirectResponse
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from webauthn import generate_registration_options,generate_authentication_options,verify_registration_response,verify_authentication_response
from webauthn.helpers import options_to_json,bytes_to_base64url,base64url_to_bytes
from webauthn.helpers.structs import AuthenticatorSelectionCriteria,ResidentKeyRequirement,UserVerificationRequirement,PublicKeyCredentialDescriptor
from webauthn.helpers.exceptions import InvalidRegistrationResponse,InvalidAuthenticationResponse
from app.models import PasskeyCredential,PasskeyChallenge,User,Session as UserSession,Role
from app.database import get_db
from app.secret_storage import session_digest
from app.security import claim_totp,create_session_token,create_device_fingerprint
from app.main import get_current_user,log_audit,templates

router=APIRouter()
from app.public_origin import ORIGIN, RP_ID
templates.env.globals['passkey_origin']=ORIGIN

def check_origin(request):
    origin=urlsplit(ORIGIN)
    if origin.path or origin.query or origin.fragment or origin.username or origin.password:
        raise HTTPException(503,'Passkey origin must contain only scheme, host and optional port')
    if origin.scheme not in {'http','https'} or (origin.scheme!='https' and origin.hostname!='localhost'):
        raise HTTPException(503,'Passkeys require HTTPS or the configured localhost development origin')
    if origin.hostname!=RP_ID and not (origin.hostname or '').endswith('.'+RP_ID):
        raise HTTPException(503,'Invalid passkey relying-party configuration')
    if request.url.scheme!=origin.scheme or request.headers.get('host')!=origin.netloc:
        raise HTTPException(400,'Open '+ORIGIN+' to use passkeys. Passkeys are bound to the configured domain.')

def authenticated(user):
    if not user:raise HTTPException(401,'Sign in first')
    return user

def verified_code(db,user,body):
    if not user.totp_enabled or not claim_totp(db,user,str(body.get('code',''))):
        raise HTTPException(400,'A current authenticator code is required to manage passkeys')

async def body_json(request):
    raw=await request.body()
    if len(raw)>65536:raise HTTPException(413,'Request too large')
    try:
        body=json.loads(raw)
        if not isinstance(body,dict):raise ValueError()
        return body
    except (ValueError,TypeError):raise HTTPException(400,'Expected a JSON object')

def issue(db,options,purpose,user=None,session=None,name=None):
    # Bound challenge retention; signatures remain single-use and browser-bound.
    db.query(PasskeyChallenge).filter(PasskeyChallenge.expires_at < datetime.utcnow() - timedelta(days=1)).delete(synchronize_session=False)
    token=secrets.token_urlsafe(32)
    db.add(PasskeyChallenge(token_hash=hashlib.sha256(token.encode()).hexdigest(),challenge=bytes_to_base64url(options.challenge),purpose=purpose,user_id=user.id if user else None,session_id=session.id if session else None,expires_at=datetime.utcnow()+timedelta(minutes=5),credential_name=name))
    db.commit()
    response=JSONResponse(json.loads(options_to_json(options)))
    response.set_cookie('passkey_ceremony',token,httponly=True,secure=ORIGIN.startswith('https:'),samesite='strict',max_age=300,path='/api/passkeys')
    return response


def limit_ceremony(request, db, scope):
    from app.security import allow_signin_attempt

    if not allow_signin_attempt(db, "passkey:" + scope, request.client.host):
        raise HTTPException(429, "Too many passkey requests. Try again in five minutes.",
                            headers={"Retry-After": "300"})

def consume(request,db,purpose,user=None):
    token=request.cookies.get('passkey_ceremony','')
    token_hash=hashlib.sha256(token.encode()).hexdigest()
    query=db.query(PasskeyChallenge).filter(PasskeyChallenge.token_hash==token_hash,PasskeyChallenge.purpose==purpose,PasskeyChallenge.used==False,PasskeyChallenge.expires_at>datetime.utcnow())
    if user:query=query.filter(PasskeyChallenge.user_id==user.id,PasskeyChallenge.session_id==request.state.session.id)
    pending=query.first()
    if not pending:raise HTTPException(400,'Passkey request expired, already used or belongs to another session. Try again.')
    expected=pending.challenge;name=pending.credential_name;account_id=pending.user_id
    if query.update({'used':True},synchronize_session=False)!=1:
        db.rollback();raise HTTPException(409,'Passkey request already consumed')
    db.commit()
    return base64url_to_bytes(expected),name,account_id

@router.get('/passkeys')
async def passkey_page(request:Request,user:User=Depends(get_current_user),db:Session=Depends(get_db)):
    if not user:return RedirectResponse('/login',status_code=303)
    keys=db.query(PasskeyCredential).filter(PasskeyCredential.user_id==user.id).order_by(PasskeyCredential.created_at.desc()).all()
    return templates.TemplateResponse('passkeys.html',{'request':request,'user':user,'Role':Role,'keys':keys,'canonical':request.url.scheme+'://'+request.headers.get('host','')==ORIGIN})

@router.post('/api/passkeys/register/options')
async def register_options(request:Request,user:User=Depends(get_current_user),db:Session=Depends(get_db)):
    authenticated(user);check_origin(request)
    body=await body_json(request)
    limit_ceremony(request, db, "manage:" + user.id)
    verified_code(db,user,body)
    name=str(body.get('name','My passkey')).strip()
    if not 1<=len(name)<=100:raise HTTPException(400,'Use a passkey name of 1–100 characters')
    credentials=db.query(PasskeyCredential).filter(PasskeyCredential.user_id==user.id,PasskeyCredential.rp_id==RP_ID).all()
    if len(credentials)>=10:raise HTTPException(400,'Remove an unused passkey before adding another')
    options=generate_registration_options(rp_id=RP_ID,rp_name='Session Enterprise',user_id=user.id.encode(),user_name=user.email,user_display_name=user.full_name,
        authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.REQUIRED,require_resident_key=True,user_verification=UserVerificationRequirement.REQUIRED),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(key.credential_id)) for key in credentials])
    return issue(db,options,'register',user,request.state.session,name)

@router.post('/api/passkeys/register/verify')
async def register_verify(request:Request,user:User=Depends(get_current_user),db:Session=Depends(get_db)):
    authenticated(user);check_origin(request)
    body=await body_json(request);challenge,name,_=consume(request,db,'register',user)
    try:
        result=verify_registration_response(credential=body,expected_challenge=challenge,expected_rp_id=RP_ID,expected_origin=ORIGIN,require_user_verification=True)
    except Exception:
        raise HTTPException(400,'Passkey registration could not be verified. Start again.')
    key=PasskeyCredential(id=str(uuid.uuid4()),user_id=user.id,tenant_id=user.tenant_id,credential_id=bytes_to_base64url(result.credential_id),public_key=bytes_to_base64url(result.credential_public_key),sign_count=result.sign_count,name=name,rp_id=RP_ID,backed_up=result.credential_backed_up,
        transports=[v for v in body.get('response',{}).get('transports',[]) if v in {'internal','hybrid','usb','nfc','ble','smart-card'}])
    db.add(key)
    try:log_audit(db,user.tenant_id,'passkey_registered',user_id=user.id,session_id=request.state.session.id,resource_type='passkey',resource_id=key.id,details={'name':name,'user_verified':result.user_verified})
    except IntegrityError:db.rollback();raise HTTPException(409,'This passkey is already registered')
    response=JSONResponse({'status':'registered','name':name});response.delete_cookie('passkey_ceremony',path='/api/passkeys');return response

@router.post('/api/passkeys/authenticate/options')
async def authenticate_options(request:Request,db:Session=Depends(get_db)):
    from sqlalchemy import func
    check_origin(request)
    body=await body_json(request)
    email=str(body.get('email','')).strip().lower()
    if not email or len(email)>254:raise HTTPException(400,'Enter your work email before choosing passkey sign-in')
    limit_ceremony(request, db, "signin:" + email)
    user=db.query(User).filter(func.lower(User.email)==email).first()
    credentials=db.query(PasskeyCredential).filter(PasskeyCredential.user_id==user.id,PasskeyCredential.rp_id==RP_ID).all() if user and user.is_active and user.tenant.is_active else []
    if not credentials:
        return JSONResponse({'detail':'No Session Enterprise passkey is registered for this account on this deployment. Passkeys registered on localhost or another domain cannot be used here. Sign in with password and authenticator to manage this deployment’s passkeys.', 'code':'passkey_setup_required'},status_code=409)
    options=generate_authentication_options(rp_id=RP_ID,user_verification=UserVerificationRequirement.REQUIRED,
        allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(key.credential_id)) for key in credentials])
    return issue(db,options,'authenticate',user=user)


@router.post('/api/passkeys/authenticate/verify')
async def authenticate_verify(request:Request,db:Session=Depends(get_db)):
    check_origin(request);body=await body_json(request);challenge,_,expected_user=consume(request,db,'authenticate')
    try:credential_id=bytes_to_base64url(base64url_to_bytes(body.get('id','')))
    except Exception:raise HTTPException(400,'Invalid passkey credential')
    key=db.query(PasskeyCredential).filter(PasskeyCredential.credential_id==credential_id,PasskeyCredential.rp_id==RP_ID,PasskeyCredential.user_id==expected_user).first()
    if not key:raise HTTPException(401,'This passkey is not registered for the selected Session Enterprise account. Use password and authenticator, then add your passkey.')
    user=db.query(User).filter(User.id==key.user_id,User.tenant_id==key.tenant_id).first()
    if not user or not user.is_active or not user.tenant.is_active:raise HTTPException(401,'Passkey sign-in could not be verified')
    try:
        handle=body.get('response',{}).get('userHandle')
        if handle and base64url_to_bytes(handle)!=user.id.encode():raise ValueError()
        result=verify_authentication_response(credential=body,expected_challenge=challenge,expected_rp_id=RP_ID,expected_origin=ORIGIN,credential_public_key=base64url_to_bytes(key.public_key),credential_current_sign_count=key.sign_count,require_user_verification=True)
    except Exception:raise HTTPException(401,'Passkey sign-in could not be verified')
    previous=key.sign_count
    changed=db.query(PasskeyCredential).filter(PasskeyCredential.id==key.id,PasskeyCredential.sign_count==previous).update({'sign_count':result.new_sign_count,'last_used_at':datetime.utcnow(),'backed_up':result.credential_backed_up},synchronize_session=False)
    if changed!=1:db.rollback();raise HTTPException(409,'Credential changed during verification. Try again.')
    token=create_session_token();ua=request.headers.get('user-agent','')
    session=UserSession(id=str(uuid.uuid4()),user_id=user.id,tenant_id=user.tenant_id,session_token=session_digest(token),ip_address=request.client.host,user_agent=ua,device_fingerprint=create_device_fingerprint(request.client.host,ua),expires_at=datetime.utcnow()+timedelta(days=7))
    db.add(session);db.flush();user.last_login=datetime.utcnow()
    log_audit(db,user.tenant_id,'passkey_login',user_id=user.id,session_id=session.id,resource_type='passkey',resource_id=key.id,details={'user_verified':True})
    response=JSONResponse({'status':'authenticated','redirect':'/dashboard'})
    response.set_cookie('session_token',token,httponly=True,secure=ORIGIN.startswith('https:'),samesite='lax',max_age=604800)
    response.delete_cookie('passkey_ceremony',path='/api/passkeys')
    return response

@router.post('/api/passkeys/{key_id}/remove')
async def remove_passkey(key_id:str,request:Request,user:User=Depends(get_current_user),db:Session=Depends(get_db)):
    authenticated(user);check_origin(request);body=await body_json(request)
    limit_ceremony(request, db, "manage:" + user.id)
    verified_code(db,user,body)
    key=db.query(PasskeyCredential).filter(PasskeyCredential.id==key_id,PasskeyCredential.user_id==user.id,PasskeyCredential.tenant_id==user.tenant_id).first()
    if not key:raise HTTPException(404,'Passkey not found')
    db.delete(key)
    log_audit(db,user.tenant_id,'passkey_removed',user_id=user.id,session_id=request.state.session.id,resource_type='passkey',resource_id=key_id)
    return {'status':'removed'}


def pending_transfer(db, user, session, transfer_id):
    from app.models import Transfer
    record = db.query(Transfer).filter_by(id=transfer_id, user_id=user.id, tenant_id=user.tenant_id,
                                         session_id=session.id, status="pending").first()
    if not record or record.created_at < datetime.utcnow() - timedelta(minutes=5):
        raise HTTPException(409, "Transfer is missing, expired or already processed")
    return record


def transfer_binding(record):
    values = [record.id, record.user_id, record.tenant_id, record.session_id, record.recipient, record.amount]
    return hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()


@router.post("/api/passkeys/transfer/{transfer_id}/options")
async def transfer_options(transfer_id: str, request: Request, user=Depends(get_current_user), db: Session = Depends(get_db)):
    authenticated(user)
    check_origin(request)
    session = request.state.session
    record = pending_transfer(db, user, session, transfer_id)
    keys = db.query(PasskeyCredential).filter_by(user_id=user.id, tenant_id=user.tenant_id, rp_id=RP_ID).all()
    if not keys:
        raise HTTPException(409, "Register a passkey first, or use an authenticator code for this transfer")
    options = generate_authentication_options(rp_id=RP_ID, user_verification=UserVerificationRequirement.REQUIRED,
        allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(key.credential_id)) for key in keys])
    response = issue(db, options, "transfer", user, session, transfer_binding(record))
    return response


@router.post("/api/passkeys/transfer/{transfer_id}/verify")
async def transfer_verify(transfer_id: str, request: Request, user=Depends(get_current_user), db: Session = Depends(get_db)):
    from app.main import assess_transfer, complete_transfer
    authenticated(user)
    check_origin(request)
    session = request.state.session
    body = await body_json(request)
    challenge, binding, _ = consume(request, db, "transfer", user)
    record = pending_transfer(db, user, session, transfer_id)
    if binding != transfer_binding(record):
        raise HTTPException(409, "Transfer details changed. Start a fresh approval.")
    expected = record.recipient, record.amount
    key = db.query(PasskeyCredential).filter_by(user_id=user.id, tenant_id=user.tenant_id,
                                                credential_id=body.get("id"), rp_id=RP_ID).first() if isinstance(body.get("id"), str) else None
    if not key:
        raise HTTPException(401, "Passkey is unavailable for this account")
    try:
        handle = body.get("response", {}).get("userHandle")
        if handle and base64url_to_bytes(handle) != user.id.encode():
            raise ValueError("User handle mismatch")
        verified = verify_authentication_response(credential=body, expected_challenge=challenge,
            expected_rp_id=RP_ID, expected_origin=ORIGIN,
            credential_public_key=base64url_to_bytes(key.public_key), credential_current_sign_count=key.sign_count,
            require_user_verification=True)
    except (InvalidAuthenticationResponse, ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(401, "Transfer passkey could not be verified") from exc
    assessment = await assess_transfer(request, user, session, record.amount, record.recipient, db=db)
    if assessment.action not in {"allow", "step_up"}:
        log_audit(db, user.tenant_id, "transfer_blocked", user_id=user.id, session_id=session.id,
                  resource_type="transfer", resource_id=record.id, decision=assessment.action,
                  details={"reason": assessment.reason})
        raise HTTPException(403, "Transfer blocked by risk policy")
    changed = db.query(PasskeyCredential).filter_by(id=key.id, sign_count=key.sign_count).update(
        {"sign_count": verified.new_sign_count, "last_used_at": datetime.utcnow(),
         "backed_up": verified.credential_backed_up}, synchronize_session=False)
    if changed != 1:
        raise HTTPException(409, "Credential changed during approval. Try again.")
    complete_transfer(db, user, session, record, assessment, approval="passkey", expected=expected)
    response = JSONResponse({"status": "completed", "message": f"Demo transfer of ${record.amount} to {record.recipient} recorded."})
    response.delete_cookie("passkey_ceremony", path="/api/passkeys")
    return response


def recovery_target(request, db):
    from app.main import recoverable_session
    from app.policy import VERIFY_STATES

    session = recoverable_session(request, db)
    if not session or session.status not in VERIFY_STATES:
        raise HTTPException(409, "No session is eligible for verification")
    if not session.user.is_active or not session.user.tenant.is_active:
        raise HTTPException(403, "Account unavailable")
    request.state.session = session
    return session


@router.post("/api/passkeys/recovery/options")
def recovery_options(request: Request, db: Session = Depends(get_db)):
    check_origin(request)
    session = recovery_target(request, db)
    limit_ceremony(request, db, "recovery:" + session.id)
    keys = db.query(PasskeyCredential).filter_by(user_id=session.user_id, tenant_id=session.tenant_id, rp_id=RP_ID).all()
    if not keys:
        raise HTTPException(409, "This account can recover with its authenticator code")
    options = generate_authentication_options(rp_id=RP_ID, user_verification=UserVerificationRequirement.REQUIRED,
        allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(key.credential_id)) for key in keys])
    return issue(db, options, "recovery", session.user, session, session.status)


@router.post("/api/passkeys/recovery/verify")
async def recovery_verify(request: Request, db: Session = Depends(get_db)):
    from app.main import rotate_recovered_session

    check_origin(request)
    session = recovery_target(request, db)
    body = await body_json(request)
    challenge, expected_state, _ = consume(request, db, "recovery", session.user)
    if session.status != expected_state:
        raise HTTPException(409, "Session state changed. Start verification again.")
    key = db.query(PasskeyCredential).filter_by(user_id=session.user_id, tenant_id=session.tenant_id,
        rp_id=RP_ID, credential_id=body.get("id")).first() if isinstance(body.get("id"), str) else None
    if not key:
        raise HTTPException(401, "Passkey unavailable for this session")
    try:
        handle = body.get("response", {}).get("userHandle")
        if handle and base64url_to_bytes(handle) != session.user_id.encode():
            raise ValueError("User handle mismatch")
        result = verify_authentication_response(credential=body, expected_challenge=challenge,
            expected_rp_id=RP_ID, expected_origin=ORIGIN, credential_public_key=base64url_to_bytes(key.public_key),
            credential_current_sign_count=key.sign_count, require_user_verification=True)
    except (InvalidAuthenticationResponse, ValueError, TypeError, AttributeError) as error:
        raise HTTPException(401, "Session recovery passkey could not be verified") from error
    if db.query(PasskeyCredential).filter_by(id=key.id, sign_count=key.sign_count).update(
        {"sign_count": result.new_sign_count, "last_used_at": datetime.utcnow(), "backed_up": result.credential_backed_up}
    ) != 1:
        raise HTTPException(409, "Passkey changed during verification")
    response = JSONResponse({"status": "recovered", "redirect": "/dashboard"})
    response.delete_cookie("passkey_ceremony", path="/api/passkeys")
    return rotate_recovered_session(db, request, session, response, "passkey", expected_state=expected_state)
