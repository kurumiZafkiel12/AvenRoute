param([Parameter(Mandatory)][string]$Directory, [string]$PrereleaseTag = '')
# Single reviewed CI archive, run 48946399072. All other releases require normal trust.
$testArchive = 'AvenRoute-0.1.9-windows-x86_64-unsigned-test.zip'
$testDigest = '41531dde370410b7db8e728434d320b0264399c07b3395016ffed2a8e37a0519'
$ErrorActionPreference='Stop'
$blocked = @('01C2D721191AF688223D291F59F054D50CA3EE31')
function Test-WindowsImage([IO.FileInfo]$Image, [bool]$PinnedTest) {
  $bytes = [IO.File]::ReadAllBytes($Image.FullName)
  if ($bytes.Length -gt 1 -and [Text.Encoding]::Unicode.GetString($bytes,1,$bytes.Length-1).Contains('DEV TRUST')) {
    throw "Development marker found in $($Image.Name)"
  }
  foreach ($encoding in [Text.Encoding]::ASCII,[Text.Encoding]::Unicode) {
    if ($encoding.GetString($bytes).Contains('DEV TRUST')) {throw "Development marker found in $($Image.Name)"}
  }
  if ($Image.Extension -eq '.so') {return}
  $sig=Get-AuthenticodeSignature -LiteralPath $Image.FullName
  $cert=$sig.SignerCertificate
  if ($cert -and ($cert.Thumbprint -in $blocked -or $cert.Subject -eq $cert.Issuer -or $cert.Subject -match 'Local Verification|Test Certificate')) {
    throw "Test certificate rejected on $($Image.Name)"
  }
  if ($PinnedTest -and $Image.Name -ceq 'AvenRoute.exe' -and $sig.Status -eq 'NotSigned' -and !$cert) {
    Write-Warning 'v0.1.9 pinned unsigned test executable only. Not approved for stable distribution.'
    return
  }
  if ($sig.Status -ne 'Valid') {throw "Invalid Windows signature on $($Image.Name): $($sig.Status)"}
}
function Test-ReleaseTree([string]$Root,[int]$Depth, [bool]$PinnedTest = $false) {
  if ($Depth -gt 3) { throw 'Nested release package limit exceeded' }
  foreach ($item in Get-ChildItem -LiteralPath $Root -Recurse -File) {
    if ($item.Extension -ieq '.zip') {
      $dest = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
      Expand-Archive -LiteralPath $item.FullName -DestinationPath $dest
      $pinned = $Depth -eq 0 -and $PrereleaseTag -ceq 'v0.1.9' -and $item.Name -ceq $testArchive -and
          (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -eq $testDigest
      Test-ReleaseTree $dest ($Depth+1) $pinned
    } elseif ($item.Extension -in '.exe','.dll','.so') {
      if ($item.Name -ieq 'AvenRoute.exe' -and $item.Name -cne 'AvenRoute.exe') {throw 'Wrong kernel case'}
      Test-WindowsImage $item $PinnedTest
    }
  }
}
Test-ReleaseTree (Resolve-Path $Directory).Path 0
Write-Output 'PASS: Windows release policy'
