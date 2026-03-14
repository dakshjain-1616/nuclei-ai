"""
Nuclei Binary Auto-Installer Module

Detects OS/architecture, downloads Nuclei binary from GitHub releases,
and verifies the installation.
"""

import os
import platform
import shutil
import requests
import tarfile
import zipfile
import stat
import subprocess
from pathlib import Path
from typing import Optional, Tuple
import logging

logger = logging.getLogger(__name__)

# Allow overrides via environment variables
NUCLEI_VERSION = os.environ.get("NUCLEI_AI_NUCLEI_VERSION", "v3.3.0")
GITHUB_RELEASES_URL = "https://github.com/projectdiscovery/nuclei/releases/download"
INSTALL_DIR = Path(os.environ.get("NUCLEI_AI_INSTALL_DIR", str(Path.home() / ".nuclei-ai")))


def _nuclei_binary_name() -> str:
    """Return the platform-correct binary name."""
    return "nuclei.exe" if platform.system().lower() == "windows" else "nuclei"


def get_system_info() -> Tuple[str, str]:
    """Detect operating system and architecture."""
    system = platform.system().lower()
    machine = platform.machine().lower()

    if system == "darwin":
        os_name = "macOS"
    elif system == "linux":
        os_name = "linux"
    elif system == "windows":
        os_name = "windows"
    else:
        os_name = system

    if machine in ["amd64", "x86_64", "x64"]:
        arch_name = "amd64"
    elif machine in ["arm64", "aarch64"]:
        arch_name = "arm64"
    elif machine in ["i386", "i686", "x86"]:
        arch_name = "386"
    else:
        arch_name = machine

    return os_name, arch_name


def get_download_url(os_name: str, arch_name: str) -> str:
    """Construct the download URL for Nuclei binary."""
    os_lower = os_name.lower()
    version_clean = NUCLEI_VERSION.lstrip("v")
    filename = f"nuclei_{version_clean}_{os_lower}_{arch_name}.zip"
    return f"{GITHUB_RELEASES_URL}/{NUCLEI_VERSION}/{filename}"


def download_file(url: str, dest_path: Path, timeout: int = 300) -> bool:
    """Download a file with progress tracking."""
    try:
        logger.info(f"Downloading from {url}")
        response = requests.get(url, stream=True, timeout=timeout)
        response.raise_for_status()

        with open(dest_path, "wb") as f:
            for chunk in response.iter_content(chunk_size=8192):
                if chunk:
                    f.write(chunk)

        logger.info(f"Downloaded to {dest_path}")
        return True

    except requests.exceptions.RequestException as e:
        logger.error(f"Download failed: {e}")
        return False


def extract_archive(archive_path: Path, extract_to: Path) -> bool:
    """Extract tar.gz or zip archive."""
    try:
        logger.info(f"Extracting {archive_path}")

        if archive_path.suffix == ".zip":
            with zipfile.ZipFile(archive_path, "r") as zf:
                zf.extractall(extract_to)
        else:
            with tarfile.open(archive_path, "r:gz") as tf:
                tf.extractall(extract_to)

        logger.info(f"Extracted to {extract_to}")
        return True

    except (tarfile.TarError, zipfile.BadZipFile, OSError) as e:
        logger.error(f"Extraction failed: {e}")
        return False


def verify_nuclei_installation(nuclei_path: Path) -> bool:
    """Verify Nuclei binary is executable and working."""
    if not nuclei_path.exists():
        logger.error(f"Nuclei binary not found at {nuclei_path}")
        return False

    # Ensure executable bit is set (no-op on Windows)
    try:
        current_mode = nuclei_path.stat().st_mode
        nuclei_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError as e:
        logger.warning(f"Could not set executable permissions: {e}")

    # Test execution
    try:
        result = subprocess.run(
            [str(nuclei_path), "-version"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode == 0:
            logger.info(f"Nuclei verified: {result.stdout.strip().split(chr(10))[0]}")
            return True
        else:
            logger.error(f"Nuclei version check failed: {result.stderr}")
            return False
    except subprocess.TimeoutExpired:
        logger.error("Nuclei version check timed out")
        return False
    except Exception as e:
        logger.error(f"Nuclei verification error: {e}")
        return False


def install_nuclei(force: bool = False) -> Optional[Path]:
    """Main installation function — downloads and installs Nuclei if needed."""
    INSTALL_DIR.mkdir(parents=True, exist_ok=True)

    nuclei_path = INSTALL_DIR / _nuclei_binary_name()

    # Return existing valid installation unless forced
    if not force and nuclei_path.exists():
        if verify_nuclei_installation(nuclei_path):
            logger.info(f"Using existing Nuclei installation at {nuclei_path}")
            return nuclei_path
        else:
            logger.warning("Existing Nuclei installation is invalid, reinstalling...")

    # Determine download URL
    os_name, arch_name = get_system_info()
    logger.info(f"Detected: {os_name} {arch_name}")

    download_url = get_download_url(os_name, arch_name)
    archive_name = download_url.split("/")[-1]
    archive_path = INSTALL_DIR / archive_name

    if not download_file(download_url, archive_path):
        logger.error("Failed to download Nuclei")
        return None

    if not extract_archive(archive_path, INSTALL_DIR):
        logger.error("Failed to extract Nuclei archive")
        return None

    try:
        archive_path.unlink()
    except OSError:
        pass

    if verify_nuclei_installation(nuclei_path):
        logger.info(f"Nuclei successfully installed at {nuclei_path}")
        return nuclei_path
    else:
        logger.error("Nuclei installation verification failed")
        return None


def get_nuclei_path() -> Optional[Path]:
    """
    Return path to a working Nuclei binary.

    Resolution order:
      1. NUCLEI_PATH env var (explicit override)
      2. System PATH (e.g. installed via Homebrew, apt, scoop)
      3. ~/.nuclei-ai/ managed installation
      4. Auto-download and install
    """
    # 1. Explicit override
    env_path = os.environ.get("NUCLEI_PATH")
    if env_path:
        p = Path(env_path)
        if verify_nuclei_installation(p):
            return p
        logger.warning(f"NUCLEI_PATH={env_path} is not a valid Nuclei binary, ignoring")

    # 2. System PATH
    system_nuclei = shutil.which("nuclei")
    if system_nuclei:
        p = Path(system_nuclei)
        if verify_nuclei_installation(p):
            logger.info(f"Using system Nuclei at {p}")
            return p

    # 3. Managed installation
    managed = INSTALL_DIR / _nuclei_binary_name()
    if managed.exists() and verify_nuclei_installation(managed):
        return managed

    # 4. Auto-install
    return install_nuclei()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )
    path = install_nuclei()
    if path:
        print(f"✓ Nuclei installed at: {path}")
    else:
        print("✗ Installation failed")
