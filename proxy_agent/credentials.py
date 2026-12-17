import json
from urllib.parse import quote

from .security import UnsafeDestination, canonical_hostname


class CredentialStoreUnavailable(RuntimeError):
    """Raised when a trusted operating-system credential backend is unavailable."""


class OSKeyringCredentialStore:
    SERVICE_NAME = "proxy-testing-agent"
    SECURE_BACKENDS = (
        "keyring.backends.macOS",
        "keyring.backends.Windows",
        "keyring.backends.SecretService",
        "keyring.backends.kwallet",
    )

    def _keyring(self):
        try:
            import keyring
            backend = keyring.get_keyring()
            module = type(backend).__module__
            priority = backend.priority
        except Exception as error:
            raise CredentialStoreUnavailable("An OS credential store is unavailable.") from error
        if priority <= 0 or not module.startswith(self.SECURE_BACKENDS):
            raise CredentialStoreUnavailable(
                "No supported OS-protected credential store is available."
            )
        return keyring

    def set_credentials(self, credential_ref, username, password):
        keyring = self._keyring()
        value = json.dumps({"username": username, "password": password})
        try:
            keyring.set_password(self.SERVICE_NAME, credential_ref, value)
        except Exception as error:
            raise CredentialStoreUnavailable("Could not save proxy credentials to the OS store.") from error

    def get_credentials(self, credential_ref):
        keyring = self._keyring()
        try:
            value = keyring.get_password(self.SERVICE_NAME, credential_ref)
            credentials = json.loads(value) if value is not None else None
        except Exception as error:
            raise CredentialStoreUnavailable("Could not read proxy credentials from the OS store.") from error
        if not isinstance(credentials, dict) or not credentials.get("username") or not credentials.get("password"):
            raise CredentialStoreUnavailable("Saved proxy credentials are unavailable or incomplete.")
        return credentials["username"], credentials["password"]

    def delete_credentials(self, credential_ref):
        keyring = self._keyring()
        try:
            keyring.delete_password(self.SERVICE_NAME, credential_ref)
        except Exception as error:
            try:
                from keyring.errors import PasswordDeleteError
            except ImportError:
                PasswordDeleteError = ()
            if PasswordDeleteError and isinstance(error, PasswordDeleteError):
                return
            raise CredentialStoreUnavailable("Could not delete proxy credentials from the OS store.") from error


def validate_proxy_host(value):
    try:
        return canonical_hostname(value)
    except UnsafeDestination as error:
        raise ValueError("Proxy host must be a hostname or IP address, without a scheme or port.") from error


def build_proxy_url(proxy, credentials=None):
    host = proxy["host"]
    authority = f"[{host}]" if ":" in host and not host.startswith("[") else host
    auth = ""
    if credentials is not None:
        username, password = credentials
        auth = f"{quote(username, safe='')}:{quote(password, safe='')}@"
    return f"{proxy['protocol']}://{auth}{authority}:{proxy['port']}"
