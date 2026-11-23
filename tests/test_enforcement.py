import re
import pytest
from tests.test_demo import demo_client, login
from tests.test_passkeys import Authenticator, setup
from app.models import Transfer

@pytest.mark.asyncio
async def test_replay_policy_enforcement_evidence_and_simulation(demo_client):
    client, factory = demo_client
    code = await login(client, factory)
    for scenario, status in [('normal', 200), ('network', 403), ('drift', 403), ('relocation', 423), ('hijack', 401)]:
        response = await client.post('/enforcement/replay', data={'scenario': scenario})
        assert response.status_code == 303
        location = response.headers['location']
        run_id = location.split('=')[1]
        assert (await client.get(location)).status_code == 200
        assert (await client.post(f'/enforcement/{run_id}/probe')).status_code == status
        if scenario == 'network':
            assert (await client.post(f'/enforcement/{run_id}/verify', data={'code':'bad'})).status_code == 403
            assert (await client.post(f'/enforcement/{run_id}/verify', data={'code':code})).status_code == 303
            assert (await client.post(f'/enforcement/{run_id}/probe')).status_code == 200
        if scenario == 'hijack':
            assert (await client.post(f'/enforcement/{run_id}/verify', data={'code':code})).status_code == 409
            case = await client.post(f'/enforcement/{run_id}/incident')
            path = case.headers['location']
            assert 'replay protected request' in (await client.get(path)).text
            report = await client.get(path.replace('/timeline','/evidence'))
            assert any(event['details'].get('http_status') == 401 for event in report.json()['timeline'])
    proposed = {'challenge':'.55','revoke':'.9','version':'2'}
    assert 'Proposed:' in (await client.post('/enforcement/simulate', data=proposed)).text
    assert (await client.post('/enforcement/activate', data=proposed)).status_code == 303
    assert (await client.post('/enforcement/activate', data=proposed)).status_code == 409
    assert 'Policy v3' in (await client.get('/enforcement')).text
    assert (await client.get('/dashboard')).status_code == 200
    await client.get('/logout')
    await login(client, factory, 'auditor')
    assert (await client.get('/enforcement')).status_code == 403

@pytest.mark.asyncio
async def test_transfer_passkey_binds_details_and_rejects_replay(demo_client):
    client, factory = demo_client
    _, user_id, options = await setup(client, factory)
    authenticator = Authenticator()
    assert (await client.post('/api/passkeys/register/verify', json=authenticator.register(options))).status_code == 200
    response = await client.post('/transfer', data={'recipient':'review@example.com','amount':'25.50'})
    transfer_id = re.search(r'name="transfer_id" value="([^"]+)"', response.text).group(1)
    endpoint = f'/api/passkeys/transfer/{transfer_id}'
    options = (await client.post(endpoint+'/options')).json()
    signed = authenticator.authenticate(options, user_id)
    with factory() as db:
        db.query(Transfer).filter_by(id=transfer_id).update({'amount':'100'})
        db.commit()
    assert (await client.post(endpoint+'/verify', json=signed)).status_code == 409
    options = (await client.post(endpoint+'/options')).json()
    signed = authenticator.authenticate(options, user_id)
    response = await client.post(endpoint+'/verify', json=signed)
    assert response.status_code == 200, response.text
    assert (await client.post(endpoint+'/verify', json=signed)).status_code == 400
    with factory() as db:
        assert db.query(Transfer).one().status == 'completed'

@pytest.mark.asyncio
async def test_live_corroborated_drift_revokes_real_session(demo_client):
    from app.models import Session, AuditLog
    client, factory = demo_client
    await login(client, factory)
    baseline = {"consent": True, "keystroke_features": {"dwell_times": [80] * 35, "flight_times": [40] * 35}}
    assert (await client.post('/api/biometrics/enroll', json=baseline)).status_code == 200
    drift = {"keystroke_features": {"dwell_times": [150] * 35, "flight_times": [180] * 35}}
    from app.models import BiometricData
    with factory() as db:
        session = db.query(Session).one()
        session.ip_address = "192.0.2.10"
        session.user_agent = "Known device"
        db.add(BiometricData(id="prior-drift", session_id=session.id, keystroke_features=drift["keystroke_features"]))
        db.commit()
    assert (await client.get('/api/security/live')).status_code == 401
    with factory() as db:
        assert db.query(Session).one().status == 'revoked'
        assert db.query(AuditLog).filter_by(action='session_risk_decision', decision='revoke').count() == 1

@pytest.mark.asyncio
@pytest.mark.parametrize("relocation", [False, True])
async def test_protected_session_gate_and_rotation(demo_client, monkeypatch, relocation):
    from app.models import Session, AuditLog
    client, factory = demo_client
    code = await login(client, factory)
    token = client.cookies["session_token"]
    if relocation:
        monkeypatch.setenv("SESSIONLOCK_NETWORK_INVENTORY",
            '{"127.0.0.0/8":{"country":"DE","asn":"AS64513"},"192.0.2.0/24":{"country":"IN","asn":"AS64512"}}')
    with factory() as db:
        db.query(Session).update({"ip_address": "192.0.2.10"})
        db.commit()
    result = await client.get('/api/security/live')
    assert result.status_code == (423 if relocation else 403)
    assert (await client.get('/dashboard')).headers['location'] == '/session/verify'
    assert (await client.get('/session/verify')).status_code == 200
    if relocation:
        assert (await client.post('/session/verify', data={'code':code,'password':'wrong'})).status_code == 403
    recovered = await client.post('/session/verify', data={'code':code,'password':'admin123'})
    assert recovered.status_code == 303
    assert client.cookies['session_token'] != token
    assert (await client.get('/dashboard')).status_code == 200
    assert (await client.get('/api/security/live',headers={'Authorization':'Bearer '+token})).status_code == 401
    with factory() as db:
        event = db.query(AuditLog).filter_by(action="session_risk_decision").one()
        assert event.details["rule"] == ("NETWORK_RELOCATION" if relocation else "IP_CHANGE")
