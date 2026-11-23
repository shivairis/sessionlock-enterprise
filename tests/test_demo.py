"""Full demo/API integration against disposable databases, never user data."""
import sys
from pathlib import Path
from datetime import datetime, timedelta
import re
import pytest
import pyotp
import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from asgi_lifespan import LifespanManager

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo_app'))
from app import main as demo, database
from app.models import Base, User, Session, Transfer, AuditLog, Tenant
from sessionlock.api import main as api

@pytest.fixture
async def demo_client(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('SESSIONLOCK_API_KEY', 'default-key-for-isolated-demo-tests')
    monkeypatch.setenv('DEMO_APP_SECRET', 'isolated-test-key-for-authenticator-seeds')
    engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
    factory = sessionmaker(bind=engine)
    Base.metadata.create_all(engine)
    monkeypatch.setattr(database, 'SessionLocal', factory)
    database.seed_demo_data()
    monkeypatch.setattr(demo, 'init_db', lambda: None)
    def get_db():
        with factory() as db:
            yield db
    demo.app.dependency_overrides[demo.get_db] = get_db
    async with LifespanManager(api.app):
        backend = httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app), base_url='http://api')
        monkeypatch.setattr(demo.sessionlock_client, 'client', backend)
        async with LifespanManager(demo.app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=demo.app), base_url='http://demo') as client:
                yield client, factory
    demo.app.dependency_overrides.clear()
    engine.dispose()

async def login(client, factory, role='admin'):
    with factory() as db:
        user = db.query(User).filter(User.email == role+'@demo.com').one()
        code = pyotp.TOTP(user.totp_secret).now()
    response = await client.post('/login', data={'email':role+'@demo.com', 'password':role+'123', 'totp_code':code})
    assert response.status_code == 302
    return code

@pytest.mark.asyncio
@pytest.mark.parametrize('role,allowed', [('admin',{'admin','analyst','audit','operator'}),('analyst',{'admin','analyst'}),('auditor',{'audit'}),('operator',{'operator'})])
async def test_roles_and_pages(demo_client, role, allowed):
    client, factory = demo_client
    await login(client, factory, role)
    for page in ['dashboard','transfer','admin','analyst','audit','operator']:
        response = await client.get('/'+page)
        assert response.status_code == (200 if page in allowed | {'dashboard','transfer'} else 403), (page,response.text)
    await client.get('/logout')
    assert (await client.get('/dashboard')).status_code in {302,307}

@pytest.mark.asyncio
async def test_authentication_and_expiration(demo_client):
    client, factory = demo_client
    assert (await client.post('/api/biometrics',json={})).status_code == 401
    for values in [{'password':'wrong'},{'totp_code':'invalid'},{'totp_code':''}]:
        response = await client.post('/login',data={'email':'admin@demo.com','password':'admin123',**values})
        assert 'session_token' not in response.cookies
    await login(client,factory)
    token=client.cookies['session_token']
    client.cookies.clear()
    assert (await client.get('/dashboard',headers={'Authorization':'Bearer '+token})).status_code == 200
    with factory() as db:
        db.query(Session).update({'expires_at':datetime.utcnow()-timedelta(seconds=1)}); db.commit()
    assert (await client.get('/dashboard',headers={'Authorization':'Bearer '+token})).status_code in {302,307}

@pytest.mark.asyncio
async def test_transfer_challenge_tampering_and_replay(demo_client):
    client,factory=demo_client
    code=await login(client,factory)
    for amount in ['0','-5','nan','inf','1.001']:
        assert (await client.post('/transfer',data={'recipient':'friend@example.com','amount':amount})).status_code == 400
    result=await client.post('/transfer',data={'recipient':'friend@example.com','amount':'25.50'})
    assert result.status_code == 200, result.text
    assert 'action="/step-up"' in result.text
    transfer_id=re.search(r'name="transfer_id" value="([^"]+)"',result.text).group(1)
    params={'transfer_id':transfer_id,'method':'totp','code':'invalid'}
    assert (await client.post('/step-up',data=params)).status_code == 400
    params.update(code=code, amount='99999',recipient='attacker@example.com')
    result=await client.post('/step-up',data=params)
    assert result.status_code == 200, result.text
    assert '$25.50' in result.text and 'friend@example.com' in result.text
    assert (await client.post('/step-up',data=params)).status_code == 409
    with factory() as db:
        assert db.query(Transfer).filter(Transfer.status=='completed').count()==1
        assert db.query(AuditLog).filter(AuditLog.action=='transfer_completed').count()==1

@pytest.mark.asyncio
async def test_biometrics_and_backend_failure(demo_client,monkeypatch):
    client,factory=demo_client
    await login(client,factory)
    assert (await client.post('/api/biometrics/enroll',json={'consent':True,'keystroke_features':{'dwell_times':[100]*35,'flight_times':[50]*35},'mouse_features':{'velocities':[10]*35}})).status_code==200
    response=await client.post('/api/biometrics',json={'keystroke_features':{'dwell_times':[100]*12,'flight_times':[50]*12},'mouse_features':{'velocities':[10,20,30]}})
    assert response.status_code == 200,response.text
    with factory() as db:
        session=db.query(Session).one()
        assert api.session_manager.get_session(session.id).biometric_features["sample_count"] > 0
    async def unavailable(*args,**kwargs):
        raise httpx.ConnectError('offline')
    monkeypatch.setattr(demo.sessionlock_client,'assess_risk',unavailable)
    assert (await client.post('/transfer',data={'recipient':'friend','amount':'5'})).status_code==503
    with factory() as db:
        assert db.query(Transfer).count()==0

@pytest.mark.asyncio
@pytest.mark.parametrize('action',['revoke','alert','deny','unknown'])
async def test_risk_block_cannot_be_bypassed(demo_client,monkeypatch,action):
    from app.sessionlock_client import RiskAssessment,RiskScore
    client,factory=demo_client
    await login(client,factory)
    async def blocked(*args,**kwargs):
        return RiskAssessment('s',RiskScore(.95,0,0,0,0,1,.3,True,[]),action,'blocked',False)
    monkeypatch.setattr(demo.sessionlock_client,'assess_risk',blocked)
    assert (await client.post('/transfer',data={'recipient':'friend','amount':'5'})).status_code==403
    with factory() as db: assert db.query(Transfer).count()==0

@pytest.mark.asyncio
async def test_audit_content_and_session_revocation(demo_client):
    from app.audit import verify_audit
    client,factory=demo_client
    await login(client,factory,'auditor')
    with factory() as db:
        user=db.query(User).filter(User.email=='auditor@demo.com').one()
        own=db.query(Session).filter(Session.user_id==user.id).one()
        tenant_id=user.tenant_id
        session_id=own.id
        assert verify_audit(db,tenant_id)['valid']
        entry=db.query(AuditLog).one()
        entry.action='tampered';db.commit()
        assert not verify_audit(db,tenant_id)['valid']
    assert (await client.post('/sessions/'+session_id+'/revoke')).status_code==303
    assert (await client.get('/dashboard')).status_code in {302,307}


@pytest.mark.asyncio
async def test_audit_checkpoint_detects_tail_deletion(demo_client, tmp_path, monkeypatch):
    from app.audit import verify_audit

    monkeypatch.setenv("SESSIONLOCK_AUDIT_CHECKPOINT_DIR", str(tmp_path / "checkpoints"))
    client, factory = demo_client
    await login(client, factory)
    with factory() as db:
        entry = db.query(AuditLog).one()
        tenant_id = entry.tenant_id
        assert verify_audit(db, tenant_id)["valid"]
        assert entry.details["_hash_version"] == 3
        db.delete(entry)
        db.commit()
        assert verify_audit(db, tenant_id)["error"] == "Audit checkpoint missing from the chain"


@pytest.mark.asyncio
async def test_audit_checkpoint_rejects_signature_downgrade(demo_client, tmp_path, monkeypatch):
    from app.audit import checkpoint_path, verify_audit

    monkeypatch.setenv("SESSIONLOCK_AUDIT_CHECKPOINT_DIR", str(tmp_path / "checkpoints"))
    client, factory = demo_client
    await login(client, factory)
    await client.get("/logout")
    with factory() as db:
        first = db.query(AuditLog).order_by(AuditLog.created_at).first()
        tenant_id = first.tenant_id
        details = first.details
        assert verify_audit(db, tenant_id)["valid"]
        first.details = {key: value for key, value in details.items() if key != "_hash_version"}
        db.commit()
        assert verify_audit(db, tenant_id)["error"] == "Signed event was downgraded"
        first.details = details
        db.commit()
        checkpoint_path(tenant_id).unlink()
        assert verify_audit(db, tenant_id)["error"] == "Audit checkpoint file is missing"


@pytest.mark.asyncio
async def test_model_validation_report_is_visible_and_downloadable(demo_client):
    client, factory = demo_client
    path = "/api/intelligence/benchmark"
    assert (await client.get(path)).status_code == 401
    await login(client, factory, "analyst")
    page = await client.get("/intelligence")
    assert page.status_code == 200
    assert "Measured human typing" in page.text and "Shifted synthetic traffic" in page.text
    export = await client.get(path)
    assert export.headers["Content-Disposition"].startswith("attachment")
    data = export.json()
    assert data["human"]["recordings"] == 20400
    assert data["human"]["holdout_participants"] == 31
    assert data["policy"]["shifted"]["rows"] == 1600


@pytest.mark.asyncio
async def test_credentials_at_rest_and_totp_replay(demo_client, monkeypatch):
    from sqlalchemy import text
    from app.secret_storage import session_digest

    client, factory = demo_client
    monkeypatch.setenv("SESSIONLOCK_OTP_REPLAY_PROTECTION", "1")
    code = await login(client, factory)
    token = client.cookies["session_token"]
    with factory() as db:
        assert db.execute(text("SELECT session_token FROM sessions")).scalar_one() == session_digest(token)
        seed = db.execute(text("SELECT totp_secret FROM users WHERE email = 'admin@demo.com'")).scalar_one()
        assert seed.startswith("sealed:v1:")
    client.cookies.clear()
    replay = await client.post("/login", data={"email": "admin@demo.com", "password": "admin123", "totp_code": code})
    assert "session_token" not in replay.cookies
    with factory() as db:
        assert db.query(Session).count() == 1

@pytest.mark.asyncio
async def test_api_key_and_cross_site_writes(demo_client,monkeypatch):
    client,factory=demo_client
    assert (await client.post('/login',headers={'Origin':'https://untrusted.example'},data={'email':'admin@demo.com','password':'admin123'})).status_code==403
    monkeypatch.setenv('SESSIONLOCK_API_KEY','isolated-test-key')
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app),base_url='http://api') as backend:
        assert (await backend.get('/api/v1/models/status')).status_code==401
        assert (await backend.get('/api/v1/models/status',headers={'Authorization':'Bearer isolated-test-key'})).status_code==200

@pytest.mark.asyncio
async def test_admin_user_management(demo_client):
    client,factory=demo_client
    await login(client,factory)
    data={'email':'new@example.com','password':'new-password-123','full_name':'New User','role':'operator'}
    response=await client.post('/admin/users/new',data=data)
    assert response.status_code==200,response.text
    with factory() as db:
        created=db.query(User).filter(User.email==data['email']).one()
        created_id=created.id
        new_code=pyotp.TOTP(created.totp_secret).now()
        admin_id=db.query(User).filter(User.email=='admin@demo.com').one().id
    assert (await client.post('/admin/users/'+admin_id+'/status')).status_code==400
    assert (await client.post('/admin/users/'+created_id+'/role',data={'role':'auditor'})).status_code==303
    assert (await client.post('/admin/users/'+created_id+'/status')).status_code==303
    await client.get('/logout')
    response=await client.post('/login',data={'email':data['email'],'password':data['password'],'totp_code':new_code})
    assert 'session_token' not in response.cookies
    await login(client,factory,'analyst')
    assert (await client.post('/admin/users/'+created_id+'/status')).status_code==403
    assert (await client.get('/admin/users/new')).status_code==403

@pytest.mark.asyncio
async def test_workspace_search_investigation_and_export(demo_client):
    client,factory=demo_client
    await login(client,factory)
    response=await client.get('/dashboard?q=no-matching-session')
    assert response.status_code==200 and 'No sessions match your search' in response.text
    with factory() as db: selected_id=db.query(Session).one().id
    response=await client.get('/sessions/'+selected_id)
    assert response.status_code == 200 and selected_id in response.text and 'Decision history' in response.text
    export=await client.get('/api/audit/export')
    assert export.status_code==200 and 'timestamp_utc,action' in export.text
    await client.get('/logout')
    await login(client,factory,'auditor')
    assert (await client.get('/sessions/'+selected_id)).status_code==404
    await client.get('/logout')
    await login(client,factory,'operator')
    assert (await client.get('/api/audit/export')).status_code==403

@pytest.mark.asyncio
async def test_local_intelligence_and_case_management(demo_client):
    from app.models import Incident
    client,factory=demo_client
    await login(client,factory)
    assert (await client.get('/intelligence')).status_code==200
    normal=await client.post('/api/intelligence/analyze',json={})
    hostile=await client.post('/api/intelligence/analyze',json={'new_network':1,'new_device':1,'requests_per_minute':180,'biometric_deviation':.85,'failed_auth_attempts':6,'unusual_hour':1})
    assert normal.status_code==hostile.status_code==200
    assert normal.json()['risk_probability']<hostile.json()['risk_probability']
    assert hostile.json()['level']=='high' and len(hostile.json()['findings'])>=4
    assert (await client.post('/api/intelligence/analyze',json={'biometric_deviation':2})).status_code==422
    assert (await client.post('/incidents',data={'title':'Investigate unusual session','severity':'high'})).status_code==303
    with factory() as db:case_id=db.query(Incident).one().id
    assert (await client.post('/incidents/'+case_id,data={'status':'resolved','assignee':'Analyst','notes':'Reviewed evidence'})).status_code==303
    with factory() as db:assert db.query(Incident).one().status=='resolved'
    await client.get('/logout');await login(client,factory,'auditor')
    assert (await client.get('/intelligence')).status_code==403
    assert (await client.get('/incidents')).status_code==403

@pytest.mark.asyncio
async def test_self_service_signup_workspace_and_isolation(demo_client):
    from app.models import SignupEnrollment
    client,factory=demo_client
    form={'full_name':'Alex Morgan','email':'alex@newcorp.example','password':'SecureAccount123!','confirm_password':'SecureAccount123!','organization':'New Corporation','slug':'new-corporation','industry':'Technology','country':'India','timezone':'Asia/Kolkata','team_size':'11–50'}
    assert (await client.get('/signup')).status_code==200
    assert (await client.post('/signup',data={**form,'confirm_password':'different'})).status_code==400
    assert (await client.post('/signup',data=form)).status_code==303
    enrollment = await client.get('/signup/enroll')
    assert enrollment.status_code == 200
    setup_key = re.search(r'<code class="setup-key">([A-Z2-7]+)</code>', enrollment.text)[1]
    with factory() as db:
        pending=db.query(SignupEnrollment).one()
        assert pending.payload['totp_secret'].startswith('sealed:v1:')
        assert 'password' not in pending.payload
        assert not db.query(Tenant).filter(Tenant.slug==form['slug']).first()
        existing_session_id=db.query(Session).first()
    code = pyotp.TOTP(setup_key).now()
    assert (await client.post('/signup/enroll',data={'code':'invalid'})).status_code==400
    done=await client.post('/signup/enroll',data={'code':code})
    assert done.status_code==303 and done.headers['location']=='/workspace?welcome=1'
    workspace=await client.get('/workspace?welcome=1')
    assert workspace.status_code==200 and 'Your workspace is ready' in workspace.text
    with factory() as db:
        user=db.query(User).filter(User.email==form['email']).one()
        assert user.role.value=='admin' and user.totp_enabled
        assert user.tenant.settings['country']=='India'
        assert db.query(SignupEnrollment).one().payload.get('totp_secret') is None
        assert db.query(User).filter(User.tenant_id==user.tenant_id).count()==1
    assert (await client.get('/dashboard')).status_code==200
    assert 'admin@demo.com' not in (await client.get('/admin')).text
    assert (await client.post('/workspace',data={'organization':'New Name','industry':'Finance','country':'Germany','timezone':'Europe/Berlin','team_size':'51–200'})).status_code==303
    assert 'New Name' in (await client.get('/workspace')).text
    assert (await client.post('/signup/enroll',data={'code':code})).status_code==400
    await client.get('/logout')
    assert (await client.post('/login',data={'email':form['email'].upper(),'password':form['password'],'totp_code':code})).status_code==302
    await client.get('/logout')
    await login(client,factory,'analyst')
    assert (await client.post('/workspace',data={'organization':'Changed'})).status_code==403

@pytest.mark.asyncio
async def test_signup_duplicates_expiry_and_attempt_limit(demo_client):
    from app.models import SignupEnrollment
    client,factory=demo_client
    form={'full_name':'Test Admin','email':'new@company.example','password':'LongPassword123','confirm_password':'LongPassword123','organization':'Example Company','slug':'example-company','industry':'Software','country':'India','timezone':'UTC','team_size':'1–10'}
    assert (await client.post('/signup',data={**form,'email':'ADMIN@DEMO.COM'})).status_code==400
    assert (await client.post('/signup',data={**form,'slug':'demo-corp'})).status_code==400
    assert (await client.post('/signup',data=form)).status_code==303
    for _ in range(5):assert (await client.post('/signup/enroll',data={'code':'invalid'})).status_code==400
    assert (await client.get('/signup/enroll')).status_code==400
    with factory() as db:assert not db.query(User).filter(User.email==form['email']).first()
    assert (await client.post('/signup',data=form)).status_code==303
    with factory() as db:
        for row in db.query(SignupEnrollment):row.expires_at=datetime.utcnow()-timedelta(seconds=1)
        db.commit()
    assert (await client.get('/signup/enroll')).status_code==400

@pytest.mark.asyncio
async def test_biometric_consent_and_live_inference(demo_client):
    from app.models import BiometricProfile
    client,factory=demo_client
    await login(client,factory)
    sample={'consent':True,'keystroke_features':{'dwell_times':[100,110,90]*12,'flight_times':[50,60,45]*12},'mouse_features':{'velocities':[30,40,35]*12}}
    assert (await client.post('/api/biometrics',json=sample)).status_code==403
    assert (await client.post('/api/biometrics/enroll',json={**sample,'consent':False})).status_code==400
    assert (await client.post('/api/biometrics/enroll',json={**sample,'keystroke_features':{'dwell_times':[1],'flight_times':[1]}})).status_code==400
    assert (await client.post('/api/biometrics/enroll',json=sample)).status_code==200
    assert (await client.post('/api/biometrics',json=sample)).status_code==200
    snapshot=await client.get('/api/security/live')
    assert snapshot.status_code==200,snapshot.text
    data=snapshot.json()
    assert data['metrics']['active']==1
    assert 'biometric_deviation' in data['ml']['measured_fields']
    assert data['ml']['biometric_deviation']<.1
    assert (await client.get('/biometrics')).status_code==200
    assert (await client.post('/api/biometrics/disable')).status_code==200
    assert (await client.post('/api/biometrics',json=sample)).status_code==403
    with factory() as db:
        profile=db.query(BiometricProfile).one()
        assert not profile.enabled and profile.baseline['counts']==[0,0,0,0]

@pytest.mark.asyncio
async def test_forensic_filters(demo_client):
    client,factory=demo_client
    await login(client,factory)
    page=await client.get('/audit?q=no-such-evidence')
    assert page.status_code==200 and 'No matching evidence' in page.text
    page=await client.get('/audit?action=login')
    assert page.status_code==200 and 'login' in page.text
    assert (await client.get('/api/security/live')).status_code==200
    await client.get('/logout')
    assert (await client.get('/api/security/live')).status_code==401

@pytest.mark.asyncio
async def test_public_feed_cache_and_unavailable(monkeypatch):
    from app.live_security import FeedCache
    import app.live_security as live
    original=httpx.AsyncClient
    requests=[]
    def respond(request):
        requests.append(str(request.url))
        if request.url.host=='www.cisa.gov':return httpx.Response(403)
        return httpx.Response(200,json={'catalogVersion':'test','dateReleased':'2026-01-01','vulnerabilities':[{'cveID':'CVE-2026-1234','dateAdded':'2026-01-01','vulnerabilityName':'Test advisory'}]})
    monkeypatch.setattr(live.httpx,'AsyncClient',lambda **kwargs:original(transport=httpx.MockTransport(respond),**kwargs))
    cache=FeedCache();result=await cache.get()
    assert result['status']=='live' and result['items'][0]['cveID']=='CVE-2026-1234'
    assert len(requests)==2
    await cache.get();assert len(requests)==2
    def unavailable(request):return httpx.Response(503)
    monkeypatch.setattr(live.httpx,'AsyncClient',lambda **kwargs:original(transport=httpx.MockTransport(unavailable),**kwargs))
    empty=await FeedCache().get();assert empty['status']=='unavailable' and empty['items']==[]
    cache.refreshed=1;stale=await cache.get();assert stale['status']=='stale' and stale['items']

@pytest.mark.asyncio
async def test_cancelled_transfer_cannot_be_verified(demo_client):
    client,factory=demo_client
    code=await login(client,factory)
    response=await client.post('/transfer',data={'recipient':'preview@example.com','amount':'10'})
    transfer_id=re.search(r'name="transfer_id" value="([^"]+)"',response.text).group(1)
    assert (await client.post('/transfer/'+transfer_id+'/cancel')).status_code==303
    assert (await client.post('/step-up',data={'transfer_id':transfer_id,'method':'totp','code':code})).status_code==409
    with factory() as db:assert db.query(Transfer).one().status=='cancelled'
