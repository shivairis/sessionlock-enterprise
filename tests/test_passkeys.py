"""Real WebAuthn cryptographic ceremonies using an isolated software authenticator."""
import hashlib,json,secrets
from datetime import datetime,timedelta
import cbor2
import httpx
import pyotp
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import bytes_to_base64url as b64
from tests.test_demo import demo_client,login
from app.models import User,PasskeyCredential,PasskeyChallenge,Session

ORIGIN='http://localhost:8001'

class Authenticator:
    def __init__(self, rp_id='localhost'):
        self.key=ec.generate_private_key(ec.SECP256R1());self.id=secrets.token_bytes(32)
        self.rp_id = rp_id
    def client(self,challenge,kind,origin=ORIGIN):return json.dumps({'type':kind,'challenge':challenge,'origin':origin,'crossOrigin':False},separators=(',',':')).encode()
    def register(self,options,origin=ORIGIN,uv=True):
        public=self.key.public_key().public_numbers()
        cose=cbor2.dumps({1:2,3:-7,-1:1,-2:public.x.to_bytes(32,'big'),-3:public.y.to_bytes(32,'big')})
        auth=hashlib.sha256(self.rp_id.encode()).digest()+bytes([0x45 if uv else 0x41])+bytes(4)+bytes(16)+len(self.id).to_bytes(2,'big')+self.id+cose
        return {'id':b64(self.id),'rawId':b64(self.id),'type':'public-key','response':{'clientDataJSON':b64(self.client(options['challenge'],'webauthn.create',origin)),'attestationObject':b64(cbor2.dumps({'fmt':'none','attStmt':{},'authData':auth})),'transports':['internal']},'clientExtensionResults':{}}
    def authenticate(self,options,user_id,count=1,origin=ORIGIN,uv=True):
        client=self.client(options['challenge'],'webauthn.get',origin)
        auth=hashlib.sha256(self.rp_id.encode()).digest()+bytes([5 if uv else 1])+count.to_bytes(4,'big')
        signature=self.key.sign(auth+hashlib.sha256(client).digest(),ec.ECDSA(hashes.SHA256()))
        return {'id':b64(self.id),'rawId':b64(self.id),'type':'public-key','response':{'clientDataJSON':b64(client),'authenticatorData':b64(auth),'signature':b64(signature),'userHandle':b64(user_id.encode())},'clientExtensionResults':{}}

async def setup(client,factory):
    client.base_url=ORIGIN
    code=await login(client,factory)
    with factory() as db:user_id=db.query(User).filter(User.email=='admin@demo.com').one().id
    response=await client.post('/api/passkeys/register/options',json={'code':code,'name':'Test device'})
    assert response.status_code==200,response.text
    return code,user_id,response.json()

@pytest.mark.asyncio
async def test_registration_login_and_removal(demo_client):
    client,factory=demo_client
    code,user_id,options=await setup(client,factory)
    assert options['authenticatorSelection']['userVerification']=='required'
    assert options['authenticatorSelection']['residentKey']=='required'
    authenticator=Authenticator()
    credential=authenticator.register(options)
    response=await client.post('/api/passkeys/register/verify',json=credential)
    assert response.status_code==200,response.text
    assert (await client.post('/api/passkeys/register/verify',json=credential)).status_code==400
    with factory() as db:
        key=db.query(PasskeyCredential).one();key_id=key.id
        assert key.user_id==user_id and key.public_key
    assert (await client.get('/passkeys')).status_code==200
    await client.get('/logout')
    response=await client.post('/api/passkeys/authenticate/options',json={'email':'admin@demo.com'})
    signed=authenticator.authenticate(response.json(),user_id)
    response=await client.post('/api/passkeys/authenticate/verify',json=signed)
    assert response.status_code==200,response.text
    assert (await client.get('/dashboard')).status_code==200
    assert (await client.post('/api/passkeys/authenticate/verify',json=signed)).status_code==400
    with factory() as db:assert db.query(PasskeyCredential).one().sign_count==1
    assert (await client.post('/api/passkeys/'+key_id+'/remove',json={'code':'invalid'})).status_code==400
    assert (await client.post('/api/passkeys/'+key_id+'/remove',json={'code':code})).status_code==200
    with factory() as db:assert db.query(PasskeyCredential).count()==0
    await client.get('/logout')
    response=await client.post('/api/passkeys/authenticate/options',json={'email':'admin@demo.com'})
    assert response.status_code==409 and response.json()['code']=='passkey_setup_required'

@pytest.mark.asyncio
@pytest.mark.parametrize('wrong_origin,uv',[(True,True),(False,False)])
async def test_registration_rejects_wrong_origin_and_missing_verification(demo_client,wrong_origin,uv):
    client,factory=demo_client
    _,_,options=await setup(client,factory)
    result=await client.post('/api/passkeys/register/verify',json=Authenticator().register(options,origin='https://evil.example' if wrong_origin else ORIGIN,uv=uv))
    assert result.status_code==400
    with factory() as db:assert db.query(PasskeyCredential).count()==0

@pytest.mark.asyncio
async def test_authentication_tampering_account_status_and_counter(demo_client):
    client,factory=demo_client
    _,user_id,options=await setup(client,factory);authenticator=Authenticator()
    assert (await client.post('/api/passkeys/register/verify',json=authenticator.register(options))).status_code==200
    await client.get('/logout')
    for kind in ['origin','uv','handle','signature']:
        options=(await client.post('/api/passkeys/authenticate/options',json={'email':'admin@demo.com'})).json()
        signed=authenticator.authenticate(options,user_id,origin='https://evil.example' if kind=='origin' else ORIGIN,uv=kind!='uv')
        if kind=='handle':signed['response']['userHandle']=b64(b'other-account')
        if kind=='signature':signed['response']['signature']=b64(b'bad-signature')
        assert (await client.post('/api/passkeys/authenticate/verify',json=signed)).status_code==401,kind
    options=(await client.post('/api/passkeys/authenticate/options',json={'email':'admin@demo.com'})).json()
    assert (await client.post('/api/passkeys/authenticate/verify',json=authenticator.authenticate(options,user_id,count=2))).status_code==200
    await client.get('/logout')
    options=(await client.post('/api/passkeys/authenticate/options',json={'email':'admin@demo.com'})).json()
    assert (await client.post('/api/passkeys/authenticate/verify',json=authenticator.authenticate(options,user_id,count=1))).status_code==401
    options=(await client.post('/api/passkeys/authenticate/options',json={'email':'admin@demo.com'})).json()
    with factory() as db:db.query(User).filter(User.id==user_id).update({'is_active':False});db.commit()
    assert (await client.post('/api/passkeys/authenticate/verify',json=authenticator.authenticate(options,user_id,count=3))).status_code==401

@pytest.mark.asyncio
async def test_challenge_expiry_browser_binding_and_management_auth(demo_client):
    client,factory=demo_client
    assert (await client.post('/api/passkeys/register/options',json={})).status_code==401
    _,_,registration=await setup(client,factory)
    assert (await client.post('/api/passkeys/register/verify',json=Authenticator().register(registration))).status_code==200
    await client.get('/logout')
    options=(await client.post('/api/passkeys/authenticate/options',json={'email':'admin@demo.com'})).json()
    token=client.cookies.get('passkey_ceremony')
    client.cookies.clear()
    assert (await client.post('/api/passkeys/authenticate/verify',json={})).status_code==400
    client.cookies.set('passkey_ceremony',token)
    with factory() as db:db.query(PasskeyChallenge).update({'expires_at':datetime.utcnow()-timedelta(seconds=1)});db.commit()
    assert (await client.post('/api/passkeys/authenticate/verify',json={})).status_code==400
    client.base_url='http://127.0.0.1:8001'
    assert (await client.post('/api/passkeys/authenticate/options',json={'email':'admin@demo.com'})).status_code==400

@pytest.mark.asyncio
async def test_unenrolled_account_gets_setup_before_device_prompt(demo_client):
    client,factory=demo_client;client.base_url=ORIGIN
    assert (await client.post('/api/passkeys/authenticate/options',json={})).status_code==400
    for email in ['admin@demo.com','unknown@example.com']:
        response=await client.post('/api/passkeys/authenticate/options',json={'email':email})
        assert response.status_code==409 and response.json()['code']=='passkey_setup_required'
        assert 'challenge' not in response.json()
    with factory() as db:assert db.query(PasskeyChallenge).count()==0
    with factory() as db:
        user=db.query(User).filter(User.email=='admin@demo.com').one();code=pyotp.TOTP(user.totp_secret).now()
    response=await client.post('/login',data={'email':'admin@demo.com','password':'admin123','totp_code':code,'next_path':'/passkeys'})
    assert response.status_code==302 and response.headers['location']=='/passkeys'

@pytest.mark.asyncio
async def test_email_scoped_passkey_without_optional_handle(demo_client):
    client,factory=demo_client
    _,user_id,options=await setup(client,factory);authenticator=Authenticator()
    assert (await client.post('/api/passkeys/register/verify',json=authenticator.register(options))).status_code==200
    await client.get('/logout')
    response=await client.post('/api/passkeys/authenticate/options',json={'email':'admin@demo.com'})
    options=response.json()
    assert [item['id'] for item in options['allowCredentials']]==[b64(authenticator.id)]
    signed=authenticator.authenticate(options,user_id)
    signed['response']['userHandle']=None
    response=await client.post('/api/passkeys/authenticate/verify',json=signed)
    assert response.status_code==200,response.text
    assert (await client.get(response.json()['redirect'])).status_code==200
