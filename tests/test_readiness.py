def test_https_homepage_is_available_without_login(client):
    """The Kubernetes readiness probe must receive a public home page."""
    response = client.get('/', base_url='https://localhost', follow_redirects=False)

    assert response.status_code == 200
    assert b'Trust your thinking.' in response.data
    assert b'Sign in' in response.data
