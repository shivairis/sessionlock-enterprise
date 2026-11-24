import pytest

from tests.test_passkeys import Authenticator
from tests.test_demo import demo_client, login
from app import passkeys
from app.models import User


@pytest.mark.asyncio
async def test_render_domain_registration_and_login_stay_on_same_origin(demo_client, monkeypatch):
    client, factory = demo_client
    origin = 'https://sessionlock-enterprise.onrender.com'
    domain = 'sessionlock-enterprise.onrender.com'
    monkeypatch.setattr(passkeys, 'ORIGIN', origin)
    monkeypatch.setattr(passkeys, 'RP_ID', domain)
    monkeypatch.setitem(passkeys.templates.env.globals, 'passkey_origin', origin)
    client.base_url = origin
    code = await login(client, factory)
    with factory() as db:
        user_id = db.query(User).filter_by(email='admin@demo.com').one().id
    response = await client.post('/api/passkeys/register/options', json={'code': code, 'name': 'Hosted test'})
    assert response.status_code == 200, response.text
    assert response.json()['rp']['id'] == domain
    assert 'Secure' in response.headers['set-cookie']
    authenticator = Authenticator(domain)
    assert (await client.post('/api/passkeys/register/verify',
                             json=authenticator.register(response.json(), origin=origin))).status_code == 200
    for path in ['/dashboard', '/passkeys', '/websites', '/inspection', '/transfer', '/audit']:
        page = await client.get(path)
        assert page.status_code == 200
        assert 'http://localhost' not in page.text
    await client.get('/logout')
    response = await client.post('/api/passkeys/authenticate/options', json={'email': 'admin@demo.com'})
    signed = authenticator.authenticate(response.json(), user_id, origin=origin)
    result = await client.post('/api/passkeys/authenticate/verify', json=signed)
    assert result.status_code == 200, result.text
    assert result.json()['redirect'] == '/dashboard'
    assert 'Secure' in result.headers['set-cookie']
    assert (await client.get(result.json()['redirect'])).status_code == 200
