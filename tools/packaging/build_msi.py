"""Build Enterprise MSI Installer for AttackLens using WiX Toolset v3.11."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DIST_DIR = REPO_ROOT / "dist"
APP_DIR = DIST_DIR / "AttackLens"
BUILD_DIR = REPO_ROOT / "build" / "installer"
WIX_BIN = REPO_ROOT / "tools" / "wix"

CANDLE = WIX_BIN / "candle.exe"
LIGHT = WIX_BIN / "light.exe"
HEAT = WIX_BIN / "heat.exe"


def create_product_wxs() -> Path:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    wxs_path = BUILD_DIR / "AttackLensProduct.wxs"

    content = """<?xml version="1.0" encoding="UTF-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*"
           Name="AttackLens Platform (x64)"
           Language="1033"
           Version="0.4.0"
           Manufacturer="AttackLens Security"
           UpgradeCode="C8B72E19-743B-4AE2-8B14-5F795A1E2041">

    <Package InstallerVersion="500"
             Compressed="yes"
             InstallScope="perMachine"
             Platform="x64"
             Description="AttackLens Platform: Splunk Companion Engine and Live Kill Chain Analytics"
             Comments="Real-time multi-stage kill chain analytics sitting beside Splunk Universal Forwarder" />

    <MajorUpgrade DowngradeErrorMessage="A newer version of AttackLens is already installed." />
    <MediaTemplate EmbedCab="yes" />

    <!-- Splunk Companion Configuration Properties -->
    <Property Id="SPLUNK_URL" Value="https://localhost:8089" />
    <Property Id="SPLUNK_TOKEN" Value="BEARER_TOKEN" />
    <Property Id="SPLUNK_WATCH_DIR" Value="C:\\Program Files\\Splunk\\var\\log\\splunk" />
    <Property Id="DASHBOARD_PORT" Value="8087" />
    <Property Id="WIXUI_INSTALLDIR" Value="INSTALLFOLDER" />

    <!-- Directory Structure -->
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFiles64Folder">
        <Directory Id="INSTALLFOLDER" Name="AttackLens" />
      </Directory>

      <!-- Start Menu Directory -->
      <Directory Id="ProgramMenuFolder">
        <Directory Id="ApplicationProgramsFolder" Name="AttackLens Platform">
          <Component Id="C_StartMenuShortcuts" Guid="871249A0-218C-4BD2-9AE2-F7365A4B82C1">
            <Shortcut Id="StartMenuDashboard"
                      Name="AttackLens Web Dashboard"
                      Target="[INSTALLFOLDER]AttackLens.exe"
                      Arguments="serve --port [DASHBOARD_PORT]"
                      Description="Launch AttackLens Web Dashboard and API"
                      WorkingDirectory="INSTALLFOLDER" />
            <Shortcut Id="StartMenuSplunk"
                      Name="AttackLens Splunk Live Streamer"
                      Target="[INSTALLFOLDER]AttackLens.exe"
                      Arguments="splunk --url [SPLUNK_URL]"
                      Description="Stream events directly from Splunk REST endpoint"
                      WorkingDirectory="INSTALLFOLDER" />
            <Shortcut Id="StartMenuLive"
                      Name="AttackLens Directory Tailer"
                      Target="[INSTALLFOLDER]AttackLens.exe"
                      Arguments="live --watch &quot;[SPLUNK_WATCH_DIR]&quot;"
                      Description="Live tail active Splunk / Syslog directory"
                      WorkingDirectory="INSTALLFOLDER" />
            <Shortcut Id="DesktopDashboard"
                      Directory="DesktopFolder"
                      Name="AttackLens Platform"
                      Target="[INSTALLFOLDER]AttackLens.exe"
                      Arguments="serve --port [DASHBOARD_PORT]"
                      Description="AttackLens Threat Platform"
                      WorkingDirectory="INSTALLFOLDER" />
            <RemoveFolder Id="CleanUpProgramFolder" Directory="ApplicationProgramsFolder" On="uninstall" />
            <RegistryValue Root="HKCU" Key="Software\\AttackLens" Name="installed" Type="integer" Value="1" KeyPath="yes" />
          </Component>
        </Directory>
      </Directory>

      <!-- Desktop Folder -->
      <Directory Id="DesktopFolder" Name="Desktop" />
    </Directory>

    <!-- Registry Information and Environment PATH -->
    <Component Id="C_RegistryAndEnv" Directory="INSTALLFOLDER" Guid="6A43B2E1-45F2-47C8-8CD4-9F875D23C4B8" Win64="yes">
      <RegistryKey Root="HKLM" Key="Software\\AttackLens">
        <RegistryValue Type="string" Name="InstallPath" Value="[INSTALLFOLDER]" KeyPath="yes" />
        <RegistryValue Type="string" Name="Version" Value="0.4.0" />
        <RegistryValue Type="string" Name="SplunkUrl" Value="[SPLUNK_URL]" />
        <RegistryValue Type="string" Name="SplunkWatchDir" Value="[SPLUNK_WATCH_DIR]" />
        <RegistryValue Type="string" Name="DashboardPort" Value="[DASHBOARD_PORT]" />
      </RegistryKey>
      <Environment Id="PATH" Name="PATH" Value="[INSTALLFOLDER]" Permanent="no" Part="last" Action="set" System="yes" />
    </Component>

    <!-- Feature Definition -->
    <Feature Id="MainFeature" Title="AttackLens Platform" Level="1">
      <ComponentRef Id="C_StartMenuShortcuts" />
      <ComponentRef Id="C_RegistryAndEnv" />
      <ComponentGroupRef Id="AttackLensHarvested" />
    </Feature>

    <!-- UI Dialog Wizard -->
    <UI>
      <UIRef Id="WixUI_InstallDir" />
      <UIRef Id="WixUI_ErrorProgressText" />
    </UI>

  </Product>
</Wix>
"""
    wxs_path.write_text(content, encoding="utf-8")
    return wxs_path


def harvest_files() -> Path:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    out_wxs = BUILD_DIR / "AttackLensHarvested.wxs"

    cmd = [
        str(HEAT),
        "dir",
        str(APP_DIR),
        "-cg", "AttackLensHarvested",
        "-dr", "INSTALLFOLDER",
        "-scom",
        "-sreg",
        "-sfrag",
        "-srd",
        "-ag",
        "-var", "var.SourceDir",
        "-out", str(out_wxs),
    ]
    print(f"Harvesting app files with Heat: {' '.join(cmd)}")
    subprocess.run(cmd, check=True)
    return out_wxs


def compile_and_link(product_wxs: Path, harvested_wxs: Path) -> Path:
    wix_obj1 = BUILD_DIR / "AttackLensProduct.wixobj"
    wix_obj2 = BUILD_DIR / "AttackLensHarvested.wixobj"
    msi_path = DIST_DIR / "AttackLens-v0.4.0-x64.msi"

    # Candle compilation
    cmd_candle = [
        str(CANDLE),
        "-arch", "x64",
        f"-dSourceDir={APP_DIR}",
        "-ext", "WixUIExtension",
        "-ext", "WixUtilExtension",
        "-out", str(BUILD_DIR) + "\\",
        str(product_wxs),
        str(harvested_wxs),
    ]
    print(f"Compiling WiX objects with Candle: {' '.join(cmd_candle)}")
    subprocess.run(cmd_candle, check=True)

    # Light linking
    cmd_light = [
        str(LIGHT),
        "-ext", "WixUIExtension",
        "-ext", "WixUtilExtension",
        "-sval",
        "-out", str(msi_path),
        str(wix_obj1),
        str(wix_obj2),
    ]
    print(f"Linking MSI with Light: {' '.join(cmd_light)}")
    subprocess.run(cmd_light, check=True)

    print(f"Successfully compiled MSI installer -> {msi_path}")
    return msi_path


def main() -> int:
    if not CANDLE.exists() or not LIGHT.exists() or not HEAT.exists():
        print("Error: WiX toolset binaries missing from tools/wix", file=sys.stderr)
        return 1
    if not (APP_DIR / "AttackLens.exe").exists():
        print(f"Error: {APP_DIR / 'AttackLens.exe'} not found. Run PyInstaller first.", file=sys.stderr)
        return 1

    prod_wxs = create_product_wxs()
    harvest_wxs = harvest_files()
    compile_and_link(prod_wxs, harvest_wxs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
