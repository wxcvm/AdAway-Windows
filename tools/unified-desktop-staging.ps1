# Build host utility only: inspect ordinary PE headers as data; do not load the app or DLLs.
function Get-UnifiedDesktopImports {
    param([string]$Path, [bool]$RequireDll)
    $stream = [IO.File]::OpenRead($Path)
    try {
        $reader = [Reflection.PortableExecutable.PEReader]::new($stream)
        try {
            $h = $reader.PEHeaders
            $dll = ($h.CoffHeader.Characteristics -band [Reflection.PortableExecutable.Characteristics]::Dll) -ne 0
            if ($h.CoffHeader.Machine -ne [Reflection.PortableExecutable.Machine]::Amd64 -or
                $null -eq $h.PEHeader -or $h.PEHeader.Magic -ne [Reflection.PortableExecutable.PEMagic]::PE32Plus -or
                $RequireDll -ne $dll -or ((-not $dll) -and $h.PEHeader.Subsystem -ne [Reflection.PortableExecutable.Subsystem]::WindowsGui)) {
                throw "Invalid unified desktop PE architecture or type: $Path"
            }
            # The pinned native desktop uses only ordinary static imports.
            # Do not silently certify a future layout we haven't inspected.
            if ($h.PEHeader.DelayImportTableDirectory.Size -ne 0) {
                throw "Unsupported delayed import table in unified desktop: $Path"
            }
            $table = $h.PEHeader.ImportTableDirectory
            if ($table.Size -eq 0 -and $table.RelativeVirtualAddress -eq 0 -and $RequireDll) { return }
            if ($table.RelativeVirtualAddress -le 0 -or $table.Size -lt 20) { throw "Invalid unified desktop import table: $Path" }
            $data = $reader.GetSectionData($table.RelativeVirtualAddress)
            $limit = [Math]::Min($table.Size, $data.Length)
            $desc = $data.GetReader()
            for ($i = 0; $i -lt 512 -and ($i + 1)*20 -le $limit; $i++) {
                $thunk = $desc.ReadUInt32(); $stamp = $desc.ReadUInt32(); $chain = $desc.ReadUInt32()
                $rva = $desc.ReadInt32(); $iat = $desc.ReadUInt32()
                if (($thunk -bor $stamp -bor $chain -bor $rva -bor $iat) -eq 0) { return }
                if ($rva -le 0 -or $iat -eq 0) { throw "Invalid unified desktop import descriptor: $Path" }
                $str = $reader.GetSectionData($rva).GetReader()
                $name = [Text.StringBuilder]::new()
                $ended = $false
                for ($j = 0; $j -lt 255 -and $str.RemainingBytes -gt 0; $j++) {
                    $b = $str.ReadByte()
                    if ($b -eq 0) { $ended = $true; break }
                    if ($b -lt 33 -or $b -gt 126) { throw "Invalid unified desktop import name: $Path" }
                    [void]$name.Append([char]$b)
                }
                if (!$ended -or $name.ToString() -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.+-]*[.]dll$') { throw "Invalid unified desktop import name: $Path" }
                $name.ToString()
            }
            throw "Unterminated unified desktop import table: $Path"
        } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}
function Assert-UnifiedDesktopStaging {
    param([Parameter(Mandatory=$true)][string]$Root)
    $dist = Join-Path $Root 'dist'
    foreach ($path in @('webserver.exe','start.bat','update_portable.ps1','README.txt','THIRD_PARTY_LICENSES.md','resources/test.html','resources/icon.png')) {
        $p = Get-Item -LiteralPath (Join-Path $dist $path) -Force -ErrorAction Stop
        if ($p.PSIsContainer -or $p.Length -le 0 -or ($p.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Invalid mandatory unified desktop file: $path"
        }
    }
    # Reviewed OS imports for this Windows 11 x64 target. Do not consult the build
    # machine's PATH/System32: developer runtimes there can mask missing files.
    $system = @('advapi32.dll','bcrypt.dll','comdlg32.dll','crypt32.dll','dwmapi.dll','gdi32.dll',
        'iphlpapi.dll','kernel32.dll','msvcrt.dll','shell32.dll','user32.dll','uxtheme.dll',
        'winhttp.dll','wintrust.dll','ws2_32.dll','winmm.dll','psapi.dll','comctl32.dll',
        'ntdll.dll','ucrtbase.dll','ole32.dll','oleaut32.dll','secur32.dll','version.dll')
    $local = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($f in (Get-ChildItem -LiteralPath $dist -File -Force | Where-Object { $_.Extension -ieq '.dll' })) {
        if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Redirected unified desktop DLL: $($f.Name)" }
        $local.Add($f.Name,$f.FullName)
    }
    $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $todo = [Collections.Generic.Stack[string]]::new()
    $todo.Push((Join-Path $dist 'webserver.exe'))
    while ($todo.Count -gt 0) {
        $p = $todo.Pop()
        if (!$visited.Add($p)) { continue }
        foreach ($name in @(Get-UnifiedDesktopImports -Path $p -RequireDll ([IO.Path]::GetExtension($p) -ieq '.dll'))) {
            if ($name -match '^(libssl|libcrypto)') { throw "Unexpected dynamic OpenSSL dependency in unified desktop: $name" }
            if ($name -in $system -or $name -match '^api-ms-win-(core|crt)-[a-z0-9-]+-l[0-9]+-[0-9]+-[0-9]+[.]dll$') {
                if ($local.ContainsKey($name)) { throw "Unexpected bundled Windows system DLL: $name" }
                continue
            }
            if (!$local.ContainsKey($name)) { throw "Missing unified desktop DLL: $name (imported by $([IO.Path]::GetFileName($p)))" }
            $todo.Push($local[$name])
        }
    }
}
