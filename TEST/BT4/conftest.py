import pytest

from src.alert import AlertConfig, AlertManager, AlertRepository


@pytest.fixture
def make_detection():
    """Factory producing a Detection Event like the one from src/engine/detection.py."""
    def factory(**overrides):
        detection = {
            'event_type': 'detection',
            'timestamp': '2026-11-15T00:00:00Z',
            'packet_id': 1,
            'sid': 100001,
            'rev': 1,
            'msg': 'TEST rule message',
            'priority': 2,
            'classtype': 'web-application-attack',
            'src_ip': '10.0.0.5',
            'dst_ip': '192.168.1.20',
            'src_port': 40000,
            'dst_port': 80,
            'protocol': 'TCP',
            'application_protocol': 'HTTP',
            'flow_id': 'F123',
            'match_info': {'status': 'MATCH', 'contents': []},
        }
        detection.update(overrides)
        return detection
    return factory


@pytest.fixture
def make_manager(tmp_path, request):
    """Factory returning (manager, repository) writing into tmp_path.

    Repositories are tracked and closed after the test so tmp_path cleanup
    works on Windows even when a writer handle is open.
    """
    repos = getattr(request.node, '_alert_repositories', None)
    if repos is None:
        repos = []
        request.node._alert_repositories = repos

    def factory(name='alerts.jsonl', config=None, id_counter=None):
        repo = AlertRepository(tmp_path / name)
        repos.append(repo)
        manager = AlertManager(repo, config=config, id_counter=id_counter)
        return manager, repo
    return factory


@pytest.fixture(autouse=True)
def close_repositories(request):
    yield
    for repo in getattr(request.node, '_alert_repositories', []):
        repo.close()
