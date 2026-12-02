<#
.SYNOPSIS
    List the virtio, SUSE VMDP and Red Hat drivers of this Windows guest as CSV rows for
    harvester-reports --drivers-csv.

.DESCRIPTION
    Read-only: it queries Win32_PnPSignedDriver and prints one row per signed driver of a virtio
    PCI device (vendor 1AF4 or 1B36) or of a driver provided by SUSE or Red Hat:

        namespace,vm,driver_name,driver_version,driver_date,vendor_id,device_id

    vendor_id and device_id are parsed from the driver's HardwareID (PCI\VEN_xxxx&DEV_xxxx...)
    when present, so a CSV entry carries the same PCI identity as one collected live through the
    guest agent; left blank when the HardwareID has no VEN_/DEV_ pair (the loader accepts the
    columns being empty or absent).

    It changes nothing on the guest and needs no cluster permission. Use it when the live
    collection through the guest agent (--collect-guest-drivers, which needs pods/exec) is not
    possible, or to audit from a support bundle.

    Quickstart
    1. Run it in each Windows guest, for example through Ansible (win_shell), a GPO startup
       script or any remote management tool, with the VM namespace and name as known by the
       cluster:
         powershell.exe -NoProfile -ExecutionPolicy Bypass -File collect-guest-drivers.ps1 `
           -Namespace prod -VmName app01 -OutFile \\server\share\drivers\app01.csv
    2. Concatenate the files into one CSV with a single header: write the first file with the
       header and the others with -NoHeader, or on Linux:
         (head -n 1 first.csv; tail -q -n +2 *.csv) > drivers.csv
    3. Pass it to the audit (live or bundle):
         harvester-reports audit --bundle supportbundle.zip --drivers-csv drivers.csv --out report

.PARAMETER Namespace
    Kubernetes namespace of the VM (default: default).

.PARAMETER VmName
    Name of the VM in the cluster (default: the lower-case computer name; set it when the VM
    name differs from the Windows computer name, which Windows truncates to 15 characters).

.PARAMETER OutFile
    Write the rows to this file (UTF-8 without BOM, so files can be concatenated) instead of
    the standard output. Always use this parameter rather than redirecting or piping the output
    to a file yourself: in Windows PowerShell 5.1, `>` and a file redirection both default to
    UTF-16LE, which the drivers CSV loader (UTF-8 or ASCII) cannot read.

.PARAMETER NoHeader
    Omit the header line, to append the rows to another file.
#>
[CmdletBinding()]
param(
    [string]$Namespace = 'default',
    [string]$VmName = $env:COMPUTERNAME.ToLower(),
    [string]$OutFile,
    [switch]$NoHeader
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function ConvertTo-CsvField([string]$Value) {
    if ($Value -match '[",\r\n]') {
        return '"' + ($Value -replace '"', '""') + '"'
    }
    return $Value
}

function Test-GuestDriver($Driver) {
    $hardwareIds = @($Driver.HardWareID) -join ' '
    $provider = [string]$Driver.DriverProviderName
    return ($hardwareIds -match 'PCI\\VEN_(1AF4|1B36)') -or ($provider -match 'SUSE|Red Hat')
}

function Get-PciIds([string[]]$HardwareIds) {
    foreach ($id in $HardwareIds) {
        if ($id -match 'VEN_([0-9A-Fa-f]{4})&DEV_([0-9A-Fa-f]{4})') {
            return [PSCustomObject]@{
                VendorId = ('0x' + $Matches[1].ToLower())
                DeviceId = ('0x' + $Matches[2].ToLower())
            }
        }
    }
    return [PSCustomObject]@{ VendorId = ''; DeviceId = '' }
}

$rows = New-Object System.Collections.Generic.List[string]
if (-not $NoHeader) {
    $rows.Add('namespace,vm,driver_name,driver_version,driver_date,vendor_id,device_id')
}

$drivers = Get-CimInstance -ClassName Win32_PnPSignedDriver |
    Where-Object { $_.DeviceName -and (Test-GuestDriver $_) }

$seen = @{}
foreach ($driver in $drivers) {
    $date = ''
    if ($driver.DriverDate) {
        $date = ([datetime]$driver.DriverDate).ToUniversalTime().ToString('yyyy-MM-dd',
            [System.Globalization.CultureInfo]::InvariantCulture)
    }
    $pci = Get-PciIds @($driver.HardWareID)
    $fields = @($Namespace, $VmName, [string]$driver.DeviceName, [string]$driver.DriverVersion, $date,
        $pci.VendorId, $pci.DeviceId)
    $line = ($fields | ForEach-Object { ConvertTo-CsvField $_ }) -join ','
    # one row per driver: two disks give two identical block driver rows
    if (-not $seen.ContainsKey($line)) {
        $seen[$line] = $true
        $rows.Add($line)
    }
}

if ($OutFile) {
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
    [System.IO.File]::WriteAllLines($path, $rows.ToArray(), (New-Object System.Text.UTF8Encoding $false))
} else {
    $rows | Write-Output
}
