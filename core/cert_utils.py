"""
CloudixsAI Proxy Suite - Certificate Management Utilities
Handles mitmproxy CA certificate generation, installation, and trust setup.
"""

import shutil
import subprocess
import sys
from pathlib import Path

from core.logging_utils import get_logger

logger = get_logger("cert_utils")

# ───────────────── Paths ─────────────────


def get_mitmproxy_config_dir() -> Path:
    """Get the mitmproxy configuration directory."""
    home = Path.home()
    if sys.platform == "win32":
        return home / ".mitmproxy"
    return home / ".mitmproxy"


def get_ca_cert_path() -> Path:
    """Get the path to the mitmproxy CA certificate."""
    return get_mitmproxy_config_dir() / "mitmproxy-ca-cert.pem"


def get_ca_cert_der_path() -> Path:
    """Get the path to the mitmproxy CA certificate in DER format (Windows)."""
    return get_mitmproxy_config_dir() / "mitmproxy-ca-cert.cer"


def get_ca_p12_path() -> Path:
    """Get the path to the mitmproxy CA PKCS12 file."""
    return get_mitmproxy_config_dir() / "mitmproxy-ca-cert.p12"


# ───────────────── Certificate Management ─────────────────


def is_mitmproxy_installed() -> bool:
    """Check if mitmproxy is available."""
    try:
        import mitmproxy  # noqa: F401

        return True
    except ImportError:
        return False


def is_ca_certificate_ready() -> bool:
    """Check if the mitmproxy CA certificate exists and is valid."""
    cert_path = get_ca_cert_path()
    if not cert_path.exists():
        return False
    # Check file is not empty
    if cert_path.stat().st_size < 100:
        return False
    return True


def generate_ca_certificate() -> bool:
    """Generate the mitmproxy CA certificate if it doesn't exist.

    mitmproxy auto-generates the CA on first run. We trigger that by
    running mitmproxy briefly or by importing the cert module.

    Returns:
        True if certificate exists after generation, False otherwise.
    """
    if is_ca_certificate_ready():
        logger.info(
            "mitmproxy CA certificate already exists at: %s", get_ca_cert_path()
        )
        return True

    config_dir = get_mitmproxy_config_dir()
    config_dir.mkdir(parents=True, exist_ok=True)

    # Method 1: Generate the certificate with cryptography.
    try:
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        # Generate a CA cert manually
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )

        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "mitmproxy"),
                x509.NameAttribute(NameOID.COMMON_NAME, "mitmproxy"),
            ]
        )

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.utcnow())
            .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=3650))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    key_cert_sign=True,
                    key_encipherment=True,
                    digital_signature=True,
                    content_commitment=False,
                    data_encipherment=False,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
                critical=False,
            )
            .sign(private_key, hashes.SHA256())
        )

        # Write PEM certificate
        pem_path = get_ca_cert_path()
        with open(pem_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
            f.write(
                private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.TraditionalOpenSSL,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )

        # Write DER certificate for Windows
        der_path = get_ca_cert_der_path()
        with open(der_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.DER))

        logger.info("mitmproxy CA certificate generated successfully")
        return True

    except ImportError as e:
        logger.warning("Could not generate CA certificate via cryptography: %s", e)

    # Method 2: Try running mitmproxy in background to trigger auto-generation
    try:
        import threading

        def _generate():
            try:
                import sys as _sys

                from mitmproxy.tools.main import mitmdump

                # Save original args
                orig_argv = _sys.argv.copy()
                _sys.argv = ["mitmdump", "--version"]
                try:
                    mitmdump()
                except SystemExit:
                    pass
                finally:
                    _sys.argv = orig_argv
            except Exception:
                pass

        t = threading.Thread(target=_generate, daemon=True)
        t.start()
        t.join(timeout=5)

        if is_ca_certificate_ready():
            logger.info("mitmproxy CA certificate auto-generated")
            return True
    except Exception as e:
        logger.warning("Could not auto-generate mitmproxy CA: %s", e)

    return is_ca_certificate_ready()


def install_certificate_windows() -> bool:
    """Install the mitmproxy CA certificate into the Windows certificate store.

    This makes Windows trust the mitmproxy CA certificate, allowing
    the embedded QtWebEngine browser to connect through the proxy without SSL errors.

    Returns:
        True if installation was successful, False otherwise.
    """
    if not is_ca_certificate_ready():
        if not generate_ca_certificate():
            logger.error("Cannot install certificate: CA certificate not available")
            return False

    cert_path = get_ca_cert_der_path()
    if not cert_path.exists():
        # Generate DER from PEM
        pem_path = get_ca_cert_path()
        if pem_path.exists():
            try:
                from cryptography import x509
                from cryptography.hazmat.primitives import serialization

                with open(pem_path, "rb") as f:
                    pem_data = f.read()

                cert = x509.load_pem_x509_certificate(pem_data)
                with open(cert_path, "wb") as f:
                    f.write(cert.public_bytes(serialization.Encoding.DER))
            except Exception as e:
                logger.error("Failed to convert PEM to DER: %s", e)
                return False

    # Install using certutil (built-in on Windows)
    try:
        result = subprocess.run(
            ["certutil", "-addstore", "Root", str(cert_path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode == 0:
            logger.info(
                "mitmproxy CA certificate installed to Windows Trusted Root Store"
            )
            return True
        else:
            logger.warning("certutil returned non-zero: %s", result.stderr)
            # Try alternative method for non-admin
            return _install_cert_user_store(cert_path)
    except FileNotFoundError:
        logger.warning("certutil not found, trying fallback method")
        return _install_cert_user_store(cert_path)
    except subprocess.TimeoutExpired:
        logger.error("certutil timed out")
        return False


def _install_cert_user_store(cert_path: Path) -> bool:
    """Install certificate to Current User store (doesn't require admin)."""
    try:
        # Using PowerShell to install to CurrentUser\Root (doesn't require admin)
        cmd = [
            "powershell",
            "-Command",
            f"Import-Certificate -FilePath '{cert_path}' -CertStoreLocation Cert:\\CurrentUser\\Root",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            logger.info("Certificate installed to Current User store")
            return True
        else:
            logger.warning("User store install failed: %s", result.stderr)
            return False
    except Exception as e:
        logger.error("User store install exception: %s", e)
        return False


def install_certificate_linux() -> bool:
    """Install the mitmproxy CA certificate on Linux."""
    if not is_ca_certificate_ready():
        return False

    cert_path = get_ca_cert_path()
    if not cert_path.exists():
        return False

    try:
        # Copy to system CA directory
        shutil.copy2(
            cert_path, "/usr/local/share/ca-certificates/mitmproxy-ca-cert.crt"
        )
        subprocess.run(["update-ca-certificates"], check=True, timeout=30)
        logger.info("mitmproxy CA certificate installed on Linux")
        return True
    except PermissionError:
        logger.error("Root privileges required to install CA certificate on Linux")
        return False
    except Exception as e:
        logger.error("Failed to install CA certificate on Linux: %s", e)
        return False


def install_certificate_macos() -> bool:
    """Install the mitmproxy CA certificate on macOS."""
    if not is_ca_certificate_ready():
        return False

    cert_path = get_ca_cert_path()
    if not cert_path.exists():
        return False

    try:
        subprocess.run(
            [
                "security",
                "add-trusted-cert",
                "-d",
                "-r",
                "trustRoot",
                "-k",
                "/Library/Keychains/System.keychain",
                str(cert_path),
            ],
            check=True,
            timeout=30,
        )
        logger.info("mitmproxy CA certificate installed on macOS")
        return True
    except PermissionError:
        logger.error("Root privileges required to install CA certificate on macOS")
        return False
    except Exception as e:
        logger.error("Failed to install CA certificate on macOS: %s", e)
        return False


def install_certificate() -> bool:
    """Auto-detect platform and install the mitmproxy CA certificate."""
    if not is_ca_certificate_ready():
        if not generate_ca_certificate():
            return False

    platform = sys.platform
    if platform == "win32":
        return install_certificate_windows()
    elif platform == "linux":
        return install_certificate_linux()
    elif platform == "darwin":
        return install_certificate_macos()
    else:
        logger.error("Unsupported platform for certificate installation: %s", platform)
        return False


def is_certificate_installed() -> bool:
    """Check if the mitmproxy CA certificate is installed in the system trust store."""
    cert_path = get_ca_cert_path()
    if not cert_path.exists():
        return False

    if sys.platform == "win32":
        try:
            # Check if certificate exists in store
            result = subprocess.run(
                ["certutil", "-verifystore", "Root", "mitmproxy"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.returncode == 0
        except Exception:
            return False
    elif sys.platform == "linux":
        cert_path_linux = Path("/usr/local/share/ca-certificates/mitmproxy-ca-cert.crt")
        return cert_path_linux.exists()
    elif sys.platform == "darwin":
        try:
            result = subprocess.run(
                ["security", "find-certificate", "-c", "mitmproxy"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.returncode == 0
        except Exception:
            return False
    return False


def get_certificate_status() -> dict:
    """Get the full status of mitmproxy SSL certificates.

    Returns:
        Dict with keys: exists, ready, installed, config_dir, cert_path
    """
    exists = is_ca_certificate_ready()
    installed = is_certificate_installed() if exists else False
    return {
        "exists": exists,
        "ready": exists,
        "installed": installed,
        "config_dir": str(get_mitmproxy_config_dir()),
        "cert_path": str(get_ca_cert_path()) if exists else "",
        "der_path": str(get_ca_cert_der_path()) if exists else "",
    }


def get_certificate_instructions() -> str:
    """Get instructions for manually installing the mitmproxy CA certificate."""
    cert_path = get_ca_cert_path()
    instructions = f"""
=== mitmproxy SSL Certificate Installation ===

The mitmproxy CA certificate allows your browser to trust HTTPS connections
through the proxy. Without it, you will see SSL/TLS errors.

Certificate location: {cert_path}

Windows (Admin):
  certutil -addstore Root "{cert_path}"

Windows (Current User - no admin):
  Import-Certificate -FilePath "{cert_path}" -CertStoreLocation Cert:\\CurrentUser\\Root

Linux:
  sudo cp "{cert_path}" /usr/local/share/ca-certificates/mitmproxy.crt
  sudo update-ca-certificates

macOS:
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "{cert_path}"

Alternatively, visit http://mitm.it from your browser while the proxy is running.
"""
    return instructions
