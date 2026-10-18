"""Shared serialization helpers for Kea control socket configuration."""

from kea_dhcp_config_generator.models.input import ControlSocketModel


def build_control_socket_entry(socket: ControlSocketModel) -> dict:
    """Serialize a control socket using Kea spelling and stable key order."""
    entry: dict = {"socket-type": socket.socket_type}
    if socket.socket_name is not None:
        entry["socket-name"] = socket.socket_name
    if socket.socket_address is not None:
        entry["socket-address"] = socket.socket_address
    if socket.socket_port is not None:
        entry["socket-port"] = socket.socket_port
    if socket.authentication is not None:
        authentication = {"type": socket.authentication.type}
        if socket.authentication.realm is not None:
            authentication["realm"] = socket.authentication.realm
        if socket.authentication.directory is not None:
            authentication["directory"] = socket.authentication.directory
        authentication["clients"] = [
            {
                key: value
                for key, value in (
                    ("user-file", client.user_file),
                    ("password-file", client.password_file),
                )
                if value is not None
            }
            for client in socket.authentication.clients
        ]
        entry["authentication"] = authentication
    for key, value in (
        ("trust-anchor", socket.trust_anchor),
        ("cert-file", socket.cert_file),
        ("key-file", socket.key_file),
        ("cert-required", socket.cert_required),
    ):
        if value is not None:
            entry[key] = value
    return entry
