"""Unit tests for ControlSocketModel."""

import pytest
from pydantic import ValidationError

from kea_dhcp_config_generator.models.input import ControlSocketModel


def test_unix_socket_minimal():
    """Unix socket needs only socket-name."""
    data = {"socket-type": "unix", "socket-name": "/var/run/kea/kea4-ctrl-socket"}
    model = ControlSocketModel(**data)
    assert model.socket_type == "unix"
    assert model.socket_name == "/var/run/kea/kea4-ctrl-socket"
    assert model.socket_address is None
    assert model.socket_port is None


def test_http_socket_with_address_and_port():
    """HTTP socket requires authentication or TLS."""
    data = {
        "socket-type": "http",
        "socket-address": "127.0.0.1",
        "socket-port": 8004,
        "authentication": {
            "type": "basic",
            "clients": [{"password-file": "kea-api-credentials"}],
        },
    }
    model = ControlSocketModel(**data)
    assert model.socket_type == "http"
    assert model.socket_address == "127.0.0.1"
    assert model.socket_port == 8004


def test_https_socket():
    """HTTPS sockets require all TLS files."""
    data = {
        "socket-type": "https",
        "socket-address": "0.0.0.0",
        "socket-port": 8443,
        "trust-anchor": "/etc/kea/ca.pem",
        "cert-file": "/etc/kea/cert.pem",
        "key-file": "/etc/kea/key.pem",
    }
    model = ControlSocketModel(**data)
    assert model.socket_type == "https"


def test_invalid_socket_type():
    """Reject invalid socket type."""
    data = {"socket-type": "tcp", "socket-address": "127.0.0.1", "socket-port": 8004}
    with pytest.raises(ValidationError) as exc:
        ControlSocketModel(**data)
    assert "socket-type" in str(exc.value).lower()


def test_http_requires_address_or_port():
    """HTTP socket with only address is valid when secured; port is optional."""
    data = {
        "socket-type": "http",
        "socket-address": "127.0.0.1",
        "authentication": {
            "type": "basic",
            "clients": [{"password-file": "kea-api-credentials"}],
        },
    }
    model = ControlSocketModel(**data)
    assert model.socket_address == "127.0.0.1"


def test_http_without_authentication_or_tls_is_rejected():
    with pytest.raises(ValidationError, match="unsecured HTTP"):
        ControlSocketModel(socket_type="http", socket_address="127.0.0.1")


def test_http_with_complete_tls_files_is_allowed_without_authentication():
    model = ControlSocketModel(
        socket_type="http",
        socket_address="127.0.0.1",
        trust_anchor="/etc/kea/ca.pem",
        cert_file="/etc/kea/cert.pem",
        key_file="/etc/kea/key.pem",
    )
    assert model.authentication is None


def test_https_without_tls_files_is_rejected():
    with pytest.raises(ValidationError, match="requires"):
        ControlSocketModel(
            socket_type="https",
            socket_address="127.0.0.1",
            authentication={"type": "basic", "clients": [{"password-file": "kea-api-credentials"}]},
        )


def test_partial_tls_fields_are_rejected():
    with pytest.raises(ValidationError, match="all"):
        ControlSocketModel(
            socket_type="http",
            socket_address="127.0.0.1",
            authentication={"type": "basic"},
            cert_file="/etc/kea/cert.pem",
        )


@pytest.mark.parametrize(
    ("client", "expected"),
    [
        ({"password-file": "kea-api-credentials"}, (None, "kea-api-credentials")),
        (
            {"user-file": "kea-api-user", "password-file": "kea-api-password"},
            ("kea-api-user", "kea-api-password"),
        ),
    ],
)
def test_basic_authentication_client_file_credentials(client, expected):
    model = ControlSocketModel(
        socket_type="http",
        socket_address="127.0.0.1",
        authentication={
            "type": "basic",
            "directory": "/etc/kea/secrets",
            "clients": [client],
        },
    )
    parsed_client = model.authentication.clients[0]
    assert (parsed_client.user_file, parsed_client.password_file) == expected


@pytest.mark.parametrize(
    "client",
    [
        {"user": "kea-api", "password": "secret"},
        {"user": "kea-api"},
        {"password": "secret"},
        {"user": "kea-api", "password-file": "kea-api-password"},
    ],
)
def test_basic_authentication_rejects_cleartext_credentials(client):
    with pytest.raises(
        ValidationError,
        match="Kea 3.2 rejects clear-text credentials; use user-file/password-file "
        "under authentication.directory",
    ):
        ControlSocketModel(
            socket_type="http",
            socket_address="127.0.0.1",
            authentication={"type": "basic", "clients": [client]},
        )


@pytest.mark.parametrize("client", [{}, {"user-file": "kea-api-user"}])
def test_basic_authentication_requires_password_file(client):
    with pytest.raises(ValidationError, match="password-file"):
        ControlSocketModel(
            socket_type="http",
            socket_address="127.0.0.1",
            authentication={"type": "basic", "clients": [client]},
        )


def test_basic_authentication_rejects_unrecognized_client_fields():
    with pytest.raises(ValidationError, match="username"):
        ControlSocketModel(
            socket_type="http",
            socket_address="127.0.0.1",
            authentication={
                "type": "basic",
                "clients": [
                    {
                        "password-file": "kea-api-credentials",
                        "username": "kea-api",
                    }
                ],
            },
        )


@pytest.mark.parametrize(
    "fields",
    [
        {"authentication": {"type": "basic"}},
        {
            "trust-anchor": "/etc/kea/ca.pem",
            "cert-file": "/etc/kea/cert.pem",
            "key-file": "/etc/kea/key.pem",
        },
    ],
)
def test_unix_socket_rejects_http_authentication_and_tls(fields):
    with pytest.raises(ValidationError):
        ControlSocketModel(
            socket_type="unix",
            socket_name="/var/run/kea/control",
            **fields,
        )
