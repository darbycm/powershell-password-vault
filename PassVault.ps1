#Requires -Version 5.1
[CmdletBinding()]
param([string]$VaultPath)

# The vault engine also loads without a desktop when dot-sourced for testing.
function New-PvRandomBytes([int]$Length) {
    $bytes = New-Object byte[] $Length
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ,$bytes
}

function New-PvPassword([int]$Length) {
    $sets = @('abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!#$%&*+-=?@^_')
    $alphabet = $sets -join ''
    $limit = 256 - (256 % $alphabet.Length)
    $samples = New-Object byte[] ($Length * 2)
    $chars = New-Object char[] $Length
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        do {
            $rng.GetBytes($samples)
            $count = 0
            foreach ($value in $samples) {
                if ($value -lt $limit) {
                    $chars[$count++] = $alphabet[$value % $alphabet.Length]
                    if ($count -eq $Length) { break }
                }
            }
            $complete = $count -eq $Length
            foreach ($set in $sets) { if ($set.IndexOfAny($chars) -lt 0) { $complete = $false } }
        } until ($complete)
        return (-join $chars)
    } finally {
        [Array]::Clear($samples, 0, $samples.Length)
        [Array]::Clear($chars, 0, $chars.Length)
        $rng.Dispose()
    }
}

function New-PvData {
    return @{ Id = [guid]::NewGuid().ToString(); Groups = @(); Entries = @(); Preferences = @{
        LockMinutes = 5; ClipboardSeconds = 15; GeneratedLength = 24
    } }
}

function Assert-PvId($Value, [switch]$AllowEmpty) {
    $parsed = [guid]::Empty
    if ($Value -isnot [string] -or -not [guid]::TryParseExact($Value, 'D', [ref]$parsed) -or
        (-not $AllowEmpty -and $parsed -eq [guid]::Empty)) { throw 'Invalid vault identifier.' }
}

function Assert-PvText($Value, [int]$Limit, [switch]$Required) {
    if ($Value -isnot [string] -or $Value.Length -gt $Limit -or
        ($Required -and [string]::IsNullOrWhiteSpace($Value))) { throw 'Invalid vault text field.' }
}

function Assert-PvData($Data) {
    $root = [guid]::Empty.ToString()
    if ($Data -isnot [System.Collections.IDictionary] -or $Data.Groups -isnot [array] -or
        $Data.Entries -isnot [array] -or $Data.Groups.Count -gt 500 -or $Data.Entries.Count -gt 20000 -or
        $Data.Preferences -isnot [System.Collections.IDictionary]) { throw 'Invalid vault data or settings.' }
    Assert-PvId $Data.Id
    $settings = $Data.Preferences
    if ($settings.LockMinutes -isnot [int] -or $settings.LockMinutes -notin (1..60) -or
        $settings.ClipboardSeconds -isnot [int] -or $settings.ClipboardSeconds -notin (5..60) -or
        $settings.GeneratedLength -isnot [int] -or $settings.GeneratedLength -notin (12..128)) {
        throw 'Invalid vault preferences.'
    }
    $parents = @{}
    foreach ($group in $Data.Groups) {
        if ($group -isnot [System.Collections.IDictionary]) { throw 'Invalid vault group.' }
        Assert-PvId $group.Id
        Assert-PvId $group.Parent -AllowEmpty
        Assert-PvText $group.Name 100 -Required
        if ($parents.ContainsKey($group.Id)) { throw 'Duplicate group identifier.' }
        $parents[$group.Id] = $group.Parent
    }
    foreach ($group in $Data.Groups) {
        $parent = $group.Parent
        $depth = 0
        while ($parent -ne $root) {
            if (++$depth -gt 15 -or -not $parents.ContainsKey($parent)) { throw 'Invalid vault group hierarchy.' }
            $parent = $parents[$parent]
        }
    }
    $ids = @{}
    foreach ($entry in $Data.Entries) {
        if ($entry -isnot [System.Collections.IDictionary]) { throw 'Invalid vault entry.' }
        Assert-PvId $entry.Id
        Assert-PvId $entry.Group -AllowEmpty
        if ($ids.ContainsKey($entry.Id) -or ($entry.Group -ne $root -and -not $parents.ContainsKey($entry.Group))) {
            throw 'Duplicate entry identifier or invalid entry group.'
        }
        $ids[$entry.Id] = $true
        Assert-PvText $entry.Title 200 -Required
        Assert-PvText $entry.Username 1024
        Assert-PvText $entry.Password 4096
        Assert-PvText $entry.Url 2048
        Assert-PvText $entry.Notes 16000
    }
}

# The JSON reader preserves text as text even for date-shaped strings on 5.1 and 7.
function Read-PvJsonPart([Xml.XmlElement]$Node) {
    switch ($Node.GetAttribute('type')) {
        'object' {
            $fields = @{}
            foreach ($child in $Node.ChildNodes) {
                if ($child -isnot [Xml.XmlElement] -or $fields.ContainsKey($child.Name)) { throw 'Invalid or duplicate vault field.' }
                $fields[$child.Name] = Read-PvJsonPart $child
            }
            return $fields
        }
        'array' {
            $items = [Collections.Generic.List[object]]::new()
            foreach ($child in $Node.ChildNodes) { $items.Add((Read-PvJsonPart $child)) }
            return ,($items.ToArray())
        }
        'string' { return $Node.InnerText }
        'number' {
            $value = 0
            if (-not [int]::TryParse($Node.InnerText, [Globalization.NumberStyles]::Integer,
                [Globalization.CultureInfo]::InvariantCulture, [ref]$value)) { throw 'Invalid vault number.' }
            return $value
        }
        default { throw 'Unsupported vault field type.' }
    }
}

function ConvertFrom-PvJson([byte[]]$Clear) {
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Add-Type -AssemblyName System.Runtime.Serialization }
    $quotas = [Xml.XmlDictionaryReaderQuotas]::new()
    $quotas.MaxDepth = 12
    $quotas.MaxStringContentLength = 32768
    $quotas.MaxArrayLength = 250000
    $reader = [Runtime.Serialization.Json.JsonReaderWriterFactory]::CreateJsonReader($Clear, $quotas)
    try {
        $document = [Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $document.Load($reader)
        return (Read-PvJsonPart $document.DocumentElement)
    } finally { $reader.Dispose() }
}

function Assert-PvKdf {
    $types = [type[]]@([byte[]], [byte[]], [int], [Security.Cryptography.HashAlgorithmName])
    if (-not [Security.Cryptography.Rfc2898DeriveBytes].GetConstructor($types)) {
        throw 'PBKDF2-HMAC-SHA-256 is unavailable. Windows PowerShell 5.1 needs .NET Framework 4.7.2 or later.'
    }
}

function Clear-PvKeys($Keys) {
    if ($null -ne $Keys) {
        [Array]::Clear($Keys.Encryption, 0, $Keys.Encryption.Length)
        [Array]::Clear($Keys.Authentication, 0, $Keys.Authentication.Length)
    }
}

function New-PvKeys([string]$Phrase, [byte[]]$Salt = (New-PvRandomBytes 32)) {
    $password = [Text.UTF8Encoding]::new($false, $true).GetBytes($Phrase)
    $kdf = $root = $expand = $encryption = $null
    $complete = $false
    try {
        $kdf = [Security.Cryptography.Rfc2898DeriveBytes]::new($password, $Salt, 600000,
            [Security.Cryptography.HashAlgorithmName]::SHA256)
        $root = $kdf.GetBytes(32)
        $expand = [Security.Cryptography.HMACSHA256]::new($root)
        $encryption = $expand.ComputeHash([Text.Encoding]::ASCII.GetBytes("PSVAULTA/AES-CBC$([char]1)"))
        $authentication = $expand.ComputeHash([Text.Encoding]::ASCII.GetBytes("PSVAULTA/HMAC$([char]1)"))
        $complete = $true
        return @{ Salt = $Salt; Encryption = $encryption; Authentication = $authentication }
    } finally {
        [Array]::Clear($password, 0, $password.Length)
        if ($null -ne $root) { [Array]::Clear($root, 0, $root.Length) }
        if ($null -ne $encryption -and -not $complete) { [Array]::Clear($encryption, 0, $encryption.Length) }
        if ($null -ne $expand) { $expand.Dispose() }
        if ($null -ne $kdf) { $kdf.Dispose() }
    }
}

function Get-PvTag([byte[]]$Bytes, [int]$Count, $Keys) {
    $hmac = [Security.Cryptography.HMACSHA256]::new($Keys.Authentication)
    try { return ,($hmac.ComputeHash($Bytes, 0, $Count)) } finally { $hmac.Dispose() }
}

function Get-PvFingerprint([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToBase64String($sha.ComputeHash($Bytes)) } finally { $sha.Dispose() }
}

function Invoke-PvCipher([byte[]]$Bytes, [int]$Start, [int]$Count, [byte[]]$IV, $Keys, [switch]$Decrypt) {
    $aes = [Security.Cryptography.Aes]::Create()
    $transform = $null
    try {
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $transform = if ($Decrypt) { $aes.CreateDecryptor($Keys.Encryption, $IV) }
                     else { $aes.CreateEncryptor($Keys.Encryption, $IV) }
        return ,($transform.TransformFinalBlock($Bytes, $Start, $Count))
    } finally {
        if ($null -ne $transform) { $transform.Dispose() }
        $aes.Dispose()
    }
}

function Protect-PvData($Data, $Keys) {
    Assert-PvData $Data
    $clear = [Text.UTF8Encoding]::new($false, $true).GetBytes((ConvertTo-Json -InputObject $Data -Depth 8 -Compress))
    try {
        if ($clear.Length -gt (16MB - 56 - 32 - 16)) { throw 'The vault would exceed the 16 MiB file limit.' }
        $iv = New-PvRandomBytes 16
        $cipher = Invoke-PvCipher $clear 0 $clear.Length $iv $Keys
    } finally { [Array]::Clear($clear, 0, $clear.Length) }
    $signedLength = 56 + $cipher.Length
    $bytes = New-Object byte[] ($signedLength + 32)
    [Buffer]::BlockCopy([Text.Encoding]::ASCII.GetBytes('PSVAULTA'), 0, $bytes, 0, 8)
    [Buffer]::BlockCopy($Keys.Salt, 0, $bytes, 8, 32)
    [Buffer]::BlockCopy($iv, 0, $bytes, 40, 16)
    [Buffer]::BlockCopy($cipher, 0, $bytes, 56, $cipher.Length)
    [Buffer]::BlockCopy((Get-PvTag $bytes $signedLength $Keys), 0, $bytes, $signedLength, 32)
    return ,$bytes
}

function Read-PvBytes([string]$Path) {
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        ([IO.FileShare]::Read -bor [IO.FileShare]::Delete))
    try {
        $length = $stream.Length
        if ($length -gt 16MB) { throw 'The vault exceeds the 16 MiB file limit.' }
        $reader = [IO.BinaryReader]::new($stream)
        try { $bytes = $reader.ReadBytes([int]$length) } finally { $reader.Dispose() }
        if ($bytes.Length -ne $length) { throw 'The vault was truncated.' }
        return ,$bytes
    } finally { $stream.Dispose() }
}

function Unprotect-PvData([byte[]]$Bytes, [string]$Phrase) {
    $count = $Bytes.Length - 88
    if ($Bytes.Length -gt 16MB -or $count -lt 16 -or $count % 16 -ne 0 -or
        [Text.Encoding]::ASCII.GetString($Bytes, 0, 8) -cne 'PSVAULTA') { throw 'Unrecognized or incomplete vault file.' }
    $salt = New-Object byte[] 32
    [Buffer]::BlockCopy($Bytes, 8, $salt, 0, 32)
    $keys = New-PvKeys $Phrase $salt
    $complete = $false
    try {
        $signedLength = $Bytes.Length - 32
        $tag = Get-PvTag $Bytes $signedLength $keys
        $mismatch = 0
        for ($i = 0; $i -lt 32; $i++) { $mismatch = $mismatch -bor ($tag[$i] -bxor $Bytes[$signedLength + $i]) }
        if ($mismatch) { throw 'Incorrect passphrase or damaged vault.' }
        $iv = New-Object byte[] 16
        [Buffer]::BlockCopy($Bytes, 40, $iv, 0, 16)
        $clear = Invoke-PvCipher $Bytes 56 $count $iv $keys -Decrypt
        try { $data = ConvertFrom-PvJson $clear } finally { [Array]::Clear($clear, 0, $clear.Length) }
        Assert-PvData $data
        $result = @{ Data = $data; Keys = $keys; Fingerprint = Get-PvFingerprint $Bytes }
        $complete = $true
        return $result
    } finally { if (-not $complete) { Clear-PvKeys $keys } }
}

function Assert-PvLocalPath([string]$Path) {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { return }
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':')) { throw 'Choose a vault on a local NTFS drive.' }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path))
    if ($drive.DriveType -notin @('Fixed', 'Removable') -or $drive.DriveFormat -ne 'NTFS') {
        throw 'Choose a vault on a local NTFS drive.'
    }
    $candidate = $Path
    while ($candidate) {
        $attributes = try { [IO.File]::GetAttributes($candidate) }
                      catch [IO.FileNotFoundException] { $null }
        if ($null -ne $attributes -and ($attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Choose a vault path without symbolic links or reparse points.'
        }
        $candidate = [IO.Path]::GetDirectoryName($candidate)
    }
}

function Save-PvData([string]$Path, $Data, $Keys, [string]$Expected) {
    $Path = [IO.Path]::GetFullPath($Path)
    Assert-PvLocalPath $Path
    $bytes = Protect-PvData $Data $Keys
    $fingerprint = Get-PvFingerprint $bytes
    $directory = [IO.Path]::GetDirectoryName($Path)
    $token = '.portable-vault-' + [guid]::NewGuid().ToString('N')
    $stage = [IO.Path]::Combine($directory, "$token.pending.pvault")
    $backup = [IO.Path]::Combine($directory, "$token.previous.pvault")
    $lockPath = $Path + '.write-lock'
    Assert-PvLocalPath $lockPath
    $lock = [IO.FileStream]::new($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite,
        [IO.FileShare]::None, 1, [IO.FileOptions]::DeleteOnClose)
    $ownsStage = $replacementAttempted = $committed = $false
    try {
        if ($Expected -and $Expected -cne (Get-PvFingerprint (Read-PvBytes $Path))) {
            throw 'The vault changed on disk. Lock and reopen it before saving.'
        }
        $file = [IO.File]::Open($stage, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $ownsStage = $true
        try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
        if ($Expected) {
            $replacementAttempted = $true
            try { [IO.File]::Replace($stage, $Path, $backup, $false) }
            catch { throw "Replacement failed. Preserve any recovery files named $token in the vault folder. $($_.Exception.Message)" }
        } else { [IO.File]::Move($stage, $Path) }
        $committed = $true
        return $fingerprint
    } finally {
        try {
            if ($ownsStage -and (-not $replacementAttempted -or $committed)) {
                try { [IO.File]::Delete($stage) } catch [IO.IOException] {} catch [UnauthorizedAccessException] {}
            }
            if ($committed -and $replacementAttempted) {
                try { [IO.File]::Delete($backup) } catch [IO.IOException] {} catch [UnauthorizedAccessException] {}
            }
        } finally { $lock.Dispose() }
    }
}

function Show-PvError([string]$Message) {
    [void][Windows.Forms.MessageBox]::Show($script:pvForm, $Message, 'PowerShell Password Vault', 'OK', 'Warning')
}

function Update-PvActivity { $script:pvState.Activity.Restart() }

function Add-PvActivityHandlers($Control) {
    $Control.add_MouseMove({ Update-PvActivity })
    $Control.add_MouseDown({ Update-PvActivity })
    $Control.add_MouseWheel({ Update-PvActivity })
    foreach ($child in $Control.Controls) { Add-PvActivityHandlers $child }
}

function Show-PvFields([string]$Title, $Fields, [scriptblock]$Validate, [int]$GenerateLength = 0) {
    $dialog = [Windows.Forms.Form]::new()
    $dialog.Text = $Title
    $dialog.StartPosition = 'CenterParent'
    $dialog.FormBorderStyle = 'FixedDialog'
    $dialog.MaximizeBox = $dialog.MinimizeBox = $dialog.ShowInTaskbar = $false
    $dialog.AutoSize = $true
    $dialog.AutoSizeMode = 'GrowAndShrink'
    $dialog.KeyPreview = $true
    $dialog.add_KeyDown({ Update-PvActivity })
    $body = [Windows.Forms.TableLayoutPanel]::new()
    $body.AutoSize = $true
    $body.Padding = [Windows.Forms.Padding]::new(12)
    $body.ColumnCount = 2
    $dialog.Controls.Add($body)
    $editors = @{}
    $secretEditors = [Collections.Generic.List[object]]::new()
    try {
        $row = 0
        foreach ($field in $Fields) {
            $label = [Windows.Forms.Label]::new()
            $label.Text = $field.Label
            $label.AutoSize = $true
            if ($field.Options) {
                $editor = [Windows.Forms.ComboBox]::new()
                $editor.DropDownStyle = 'DropDownList'
                $editor.DisplayMember = 'Label'
                foreach ($option in $field.Options) { [void]$editor.Items.Add($option) }
                for ($i = 0; $i -lt $editor.Items.Count; $i++) {
                    if ($editor.Items[$i].Id -eq $field.Value) { $editor.SelectedIndex = $i; break }
                }
                if ($editor.SelectedIndex -lt 0) { $editor.SelectedIndex = 0 }
            } elseif ($field.Minimum) {
                $editor = [Windows.Forms.NumericUpDown]::new()
                $editor.Minimum = $field.Minimum
                $editor.Maximum = $field.Maximum
                $editor.Value = $field.Value
            } else {
                $editor = [Windows.Forms.TextBox]::new()
                $editor.MaxLength = $field.Limit
                $editor.Text = $field.Value
                if ($field.Secret) {
                    $editor.UseSystemPasswordChar = $true
                    $editor.ShortcutsEnabled = $false
                    $secretEditors.Add($editor)
                }
                if ($field.Multiline) { $editor.Multiline = $true; $editor.Height = 80; $editor.ScrollBars = 'Vertical' }
            }
            $editor.Width = 380
            $label.Anchor = 'Left'
            $body.Controls.Add($label, 0, $row)
            $body.Controls.Add($editor, 1, $row++)
            $editors[$field.Name] = $editor
        }
        if ($GenerateLength) {
            $generate = [Windows.Forms.Button]::new()
            $generate.Text = 'Generate password'
            $generate.AutoSize = $true
            $generate.add_Click({ $editors.Password.Text = New-PvPassword $GenerateLength })
            $body.Controls.Add($generate, 1, $row++)
            $reveal = [Windows.Forms.CheckBox]::new()
            $reveal.Text = 'Show password'
            $reveal.AutoSize = $true
            $reveal.add_CheckedChanged({ $editors.Password.UseSystemPasswordChar = -not $reveal.Checked })
            $body.Controls.Add($reveal, 1, $row++)
        }
        $feedback = [Windows.Forms.Label]::new()
        $feedback.AutoSize = $true
        $feedback.MaximumSize = [Drawing.Size]::new(380, 0)
        $body.Controls.Add($feedback, 1, $row++)
        $buttons = [Windows.Forms.FlowLayoutPanel]::new()
        $buttons.AutoSize = $true
        $ok = [Windows.Forms.Button]::new()
        $ok.Text = 'OK'
        $cancel = [Windows.Forms.Button]::new()
        $cancel.Text = 'Cancel'
        $cancel.DialogResult = 'Cancel'
        $buttons.Controls.Add($ok)
        $buttons.Controls.Add($cancel)
        $body.Controls.Add($buttons, 1, $row)
        $dialog.AcceptButton = $ok
        $dialog.CancelButton = $cancel
        $ok.add_Click({
            $values = @{}
            foreach ($name in $editors.Keys) {
                $fieldEditor = $editors[$name]
                $values[$name] = if ($fieldEditor -is [Windows.Forms.ComboBox]) { $fieldEditor.SelectedItem.Id }
                                 elseif ($fieldEditor -is [Windows.Forms.NumericUpDown]) { [int]$fieldEditor.Value }
                                 else { $fieldEditor.Text }
            }
            try {
                & $Validate $values
                $dialog.Tag = $values
                $dialog.DialogResult = 'OK'
            } catch { $feedback.Text = $_.Exception.Message }
        })
        Add-PvActivityHandlers $dialog
        $script:pvState.Modal = $dialog
        if ($dialog.ShowDialog($script:pvForm) -eq 'OK') { return $dialog.Tag }
    } finally {
        $script:pvState.Modal = $null
        foreach ($editor in $secretEditors) { $editor.Clear() }
        $dialog.Dispose()
    }
}

function Read-PvPassphrase([string]$Title, [switch]$Confirm) {
    $fields = @(@{ Name = 'Phrase'; Label = 'Master passphrase'; Limit = 1024; Secret = $true })
    if ($Confirm) { $fields += @{ Name = 'Repeat'; Label = 'Confirm (at least 16 characters)'; Limit = 1024; Secret = $true } }
    $values = Show-PvFields $Title $fields {
        param($Values)
        if ([string]::IsNullOrWhiteSpace($Values.Phrase)) { throw 'Enter your master passphrase.' }
        if ($Confirm -and $Values.Phrase.Length -lt 16) { throw 'Enter at least 16 characters.' }
        if ($Confirm -and -not [string]::Equals($Values.Phrase, $Values.Repeat, [StringComparison]::Ordinal)) {
            throw 'The passphrases differ.'
        }
    }
    if ($values) { return $values.Phrase }
}

function Update-PvView {
    $state = $script:pvState
    $open = $null -ne $state.Data
    $script:pvWorkspace.Enabled = $open
    $script:pvCreate.Enabled = $script:pvOpen.Enabled = -not $open
    $script:pvLock.Enabled = $open
    $script:pvStatus.Text = if ($open) { 'Unlocked: ' + [IO.Path]::GetFileName($state.Path) }
                           elseif ($state.Path) { 'Locked: ' + [IO.Path]::GetFileName($state.Path) }
                           else { 'Open or create a vault.' }
    $script:pvUsePath.Enabled = (-not $open) -and [bool]$state.Path
    $script:pvForm.Text = 'PowerShell Password Vault - 0.1 Beta'
    if ($open) { Update-PvActivity }
    $script:pvTree.BeginUpdate()
    try {
        $script:pvTree.Nodes.Clear()
        if ($open) {
            $root = [guid]::Empty.ToString()
            $nodes = @{}
            $nodes[$root] = $script:pvTree.Nodes.Add('All entries')
            $nodes[$root].Tag = $root
            foreach ($group in $state.Data.Groups) {
                $node = [Windows.Forms.TreeNode]::new($group.Name)
                $node.Tag = $group.Id
                $nodes[$group.Id] = $node
            }
            foreach ($group in ($state.Data.Groups | Sort-Object { $_.Name })) {
                [void]$nodes[$group.Parent].Nodes.Add($nodes[$group.Id])
            }
            $nodes[$root].ExpandAll()
            $script:pvTree.SelectedNode = if ($nodes.ContainsKey($state.Group)) { $nodes[$state.Group] } else { $nodes[$root] }
        }
    } finally { $script:pvTree.EndUpdate() }
    Update-PvEntries
}

function Update-PvEntries {
    $list = $script:pvEntries
    $state = $script:pvState
    $list.BeginUpdate()
    try {
        $list.Items.Clear()
        if (-not $state.Data) { return }
        $query = $script:pvSearch.Text.Trim()
        foreach ($entry in ($state.Data.Entries | Sort-Object { $_.Title })) {
            if ($query) {
                if ($entry.Title.IndexOf($query, [StringComparison]::CurrentCultureIgnoreCase) -lt 0 -and
                    $entry.Username.IndexOf($query, [StringComparison]::CurrentCultureIgnoreCase) -lt 0 -and
                    $entry.Url.IndexOf($query, [StringComparison]::CurrentCultureIgnoreCase) -lt 0) { continue }
            } elseif ($state.Group -ne [guid]::Empty.ToString() -and $entry.Group -ne $state.Group) { continue }
            $item = [Windows.Forms.ListViewItem]::new([string[]]@($entry.Title, $entry.Username, $entry.Url))
            $item.Tag = $entry
            [void]$list.Items.Add($item)
        }
    } finally { $list.EndUpdate() }
}

function Lock-PvWindow([switch]$Idle) {
    $state = $script:pvState
    $clipboardCleared = Clear-PvClipboard
    Clear-PvKeys $state.Keys
    $state.Keys = $state.Fingerprint = $state.Data = $null
    $state.Group = [guid]::Empty.ToString()
    if ($state.Modal) { $state.Modal.DialogResult = 'Cancel' }
    $script:pvSearch.Clear()
    Update-PvView
    if ($Idle) { $script:pvStatus.Text = 'Vault locked after inactivity.' }
    if (-not $clipboardCleared) { $script:pvStatus.Text += ' Clipboard cleanup failed.' }
}

function Open-PvWindowVault([string]$Path, [switch]$Create) {
    $keys = $null
    try {
        $Path = [IO.Path]::GetFullPath($Path)
        Assert-PvLocalPath $Path
        if ($Create) {
            if ([IO.File]::Exists($Path)) { throw 'Choose a new vault filename.' }
            $phrase = Read-PvPassphrase 'Create vault' -Confirm
            if ($null -eq $phrase) { return }
            $keys = New-PvKeys $phrase
            $data = New-PvData
            $fingerprint = Save-PvData $Path $data $keys
        } else {
            $bytes = Read-PvBytes $Path
            $phrase = Read-PvPassphrase 'Unlock vault'
            if ($null -eq $phrase) { return }
            $opened = Unprotect-PvData $bytes $phrase
            $keys = $opened.Keys
            $data = $opened.Data
            $fingerprint = $opened.Fingerprint
        }
        $script:pvState.Path = $Path
        $script:pvState.Data = $data
        $script:pvState.Keys = $keys
        $script:pvState.Fingerprint = $fingerprint
        $keys = $null
        Update-PvView
    } finally { Clear-PvKeys $keys }
}

function Save-PvWindowData($Next) {
    $state = $script:pvState
    if (-not $state.Data) { throw 'The vault is locked.' }
    $state.Fingerprint = Save-PvData $state.Path $Next $state.Keys $state.Fingerprint
    $state.Data = $Next
    Update-PvView
    $script:pvStatus.Text = 'Vault saved.'
}

function Edit-PvEntry($Previous) {
    $state = $script:pvState
    if (-not $state.Data) { return }
    $options = @([pscustomobject]@{ Id = [guid]::Empty.ToString(); Label = 'Ungrouped' })
    $groups = @{}
    foreach ($group in $state.Data.Groups) { $groups[$group.Id] = $group }
    foreach ($group in $state.Data.Groups) {
        $names = @($group.Name)
        $parent = $group.Parent
        while ($groups.ContainsKey($parent)) { $names = @($groups[$parent].Name) + $names; $parent = $groups[$parent].Parent }
        $options += [pscustomobject]@{ Id = $group.Id; Label = $names -join ' / ' }
    }
    $groupId = if ($Previous) { $Previous.Group } else { $state.Group }
    $fields = @(
        @{ Name = 'Title'; Label = 'Title'; Limit = 200; Value = $Previous.Title }
        @{ Name = 'Group'; Label = 'Group'; Options = $options; Value = $groupId }
        @{ Name = 'Username'; Label = 'Username'; Limit = 1024; Value = $Previous.Username }
        @{ Name = 'Password'; Label = 'Password'; Limit = 4096; Secret = $true; Value = $Previous.Password }
        @{ Name = 'Url'; Label = 'URL'; Limit = 2048; Value = $Previous.Url }
        @{ Name = 'Notes'; Label = 'Notes'; Limit = 16000; Multiline = $true; Value = $Previous.Notes }
    )
    [void](Show-PvFields 'Vault entry' $fields {
        param($Entry)
        $Entry.Title = $Entry.Title.Trim()
        $Entry.Id = if ($Previous) { $Previous.Id } else { [guid]::NewGuid().ToString() }
        if (-not $state.Data) { throw 'The vault is locked.' }
        $next = $state.Data.Clone()
        $next.Entries = @($state.Data.Entries | Where-Object { $_.Id -ne $Entry.Id }) + @($Entry)
        Save-PvWindowData $next
    } $state.Data.Preferences.GeneratedLength)
}

function Edit-PvGroup($Previous) {
    $state = $script:pvState
    if (-not $state.Data) { return }
    $fields = @(@{ Name = 'Name'; Label = 'Group name'; Limit = 100; Value = $Previous.Name })
    [void](Show-PvFields 'Vault group' $fields {
        param($Group)
        $Group.Name = $Group.Name.Trim()
        $Group.Id = if ($Previous) { $Previous.Id } else { [guid]::NewGuid().ToString() }
        $Group.Parent = if ($Previous) { $Previous.Parent } else { $state.Group }
        if (-not $state.Data) { throw 'The vault is locked.' }
        $next = $state.Data.Clone()
        $next.Groups = @($state.Data.Groups | Where-Object { $_.Id -ne $Group.Id }) + @($Group)
        Save-PvWindowData $next
    })
}

function Edit-PvPreferences {
    $state = $script:pvState
    $prefs = $state.Data.Preferences
    $fields = @(
        @{ Name = 'LockMinutes'; Label = 'Idle lock (minutes)'; Minimum = 1; Maximum = 60; Value = $prefs.LockMinutes }
        @{ Name = 'ClipboardSeconds'; Label = 'Clipboard timeout (seconds)'; Minimum = 5; Maximum = 60; Value = $prefs.ClipboardSeconds }
        @{ Name = 'GeneratedLength'; Label = 'Generated password length'; Minimum = 12; Maximum = 128; Value = $prefs.GeneratedLength }
    )
    [void](Show-PvFields 'Vault settings' $fields {
        param($Preferences)
        if (-not $state.Data) { throw 'The vault is locked.' }
        $next = $state.Data.Clone()
        $next.Preferences = $Preferences
        Save-PvWindowData $next
    })
}

function Change-PvPassphrase {
    $state = $script:pvState
    $phrase = Read-PvPassphrase 'Change master passphrase' -Confirm
    if ($null -eq $phrase -or -not $state.Data) { return }
    $keys = New-PvKeys $phrase
    try {
        $state.Fingerprint = Save-PvData $state.Path $state.Data $keys $state.Fingerprint
        Clear-PvKeys $state.Keys
        $state.Keys = $keys
        $keys = $null
        $script:pvStatus.Text = 'Master passphrase changed. Previous vault copies still use their previous passphrase.'
    } finally { Clear-PvKeys $keys }
}

function Get-PvSelectedEntry {
    if ($script:pvEntries.SelectedItems.Count) { return $script:pvEntries.SelectedItems[0].Tag }
}

function Copy-PvEntryValue([string]$Field) {
    $state = $script:pvState
    if (-not $state.Data) { return }
    $entry = Get-PvSelectedEntry
    if (-not $entry) { $script:pvStatus.Text = 'Select an entry to copy from.'; return }
    $value = $entry[$Field]
    if (-not $value) { $script:pvStatus.Text = "The selected entry has no $Field."; return }
    [Windows.Forms.Clipboard]::SetText($value)
    $state.ClipboardText = $value
    $state.ClipboardTimer.Restart()
    $script:pvStatus.Text = "$Field copied to the Windows clipboard."
}

function Clear-PvClipboard {
    $state = $script:pvState
    $copied = $state.ClipboardText
    $state.ClipboardText = $null
    $state.ClipboardTimer.Reset()
    if (-not $copied) { return $true }
    try {
        if ([Windows.Forms.Clipboard]::GetText() -ceq $copied) {
            [Windows.Forms.Clipboard]::Clear()
        }
        return $true
    } catch {
        return $false
    }
}

function Get-PvSelectedGroup {
    $state = $script:pvState
    if ($state.Data) { return ($state.Data.Groups | Where-Object { $_.Id -eq $state.Group }) }
}

function Remove-PvSelection([switch]$Group) {
    $state = $script:pvState
    $selected = if ($Group) { Get-PvSelectedGroup } else { Get-PvSelectedEntry }
    if (-not $selected) { return }
    if ($Group -and (($state.Data.Groups | Where-Object { $_.Parent -eq $selected.Id }) -or
        ($state.Data.Entries | Where-Object { $_.Group -eq $selected.Id }))) { throw 'Only empty groups can be deleted.' }
    if ([Windows.Forms.MessageBox]::Show($script:pvForm, 'Delete the selected item?', 'PowerShell Password Vault',
        'YesNo', 'Question', 'Button2') -ne 'Yes' -or -not $state.Data) { return }
    $next = $state.Data.Clone()
    if ($Group) { $next.Groups = @($next.Groups | Where-Object { $_.Id -ne $selected.Id }) }
    else { $next.Entries = @($next.Entries | Where-Object { $_.Id -ne $selected.Id }) }
    Save-PvWindowData $next
}

function Select-PvVault([switch]$Create) {
    $picker = if ($Create) { [Windows.Forms.SaveFileDialog]::new() } else { [Windows.Forms.OpenFileDialog]::new() }
    try {
        $picker.Filter = 'PowerShell Password Vault (*.pvault)|*.pvault'
        $picker.DefaultExt = 'pvault'
        $picker.RestoreDirectory = $true
        if ($Create) { $picker.OverwritePrompt = $false }
        if ($picker.ShowDialog($script:pvForm) -eq 'OK') { Open-PvWindowVault $picker.FileName -Create:$Create }
    } finally { $picker.Dispose() }
}

function New-PvToolbarButton($Bar, [string]$Text, [scriptblock]$Action) {
    $button = [Windows.Forms.Button]::new()
    $button.AutoSize = $true
    $button.Text = $Text
    $button.Tag = $Action
    $button.add_Click({
        param($Sender, $EventArgs)
        try { & $Sender.Tag } catch { Show-PvError $_.Exception.Message }
    })
    $Bar.Controls.Add($button)
    return $button
}

function Start-PvWindow([string]$InitialPath) {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or
        ($PSVersionTable.PSEdition -ne 'Desktop' -and $PSVersionTable.PSVersion.Major -lt 7)) {
        throw 'Use Windows PowerShell 5.1 or PowerShell 7 on Windows.'
    }
    if (-not [Environment]::UserInteractive -or [Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        throw 'Run the script from an interactive Windows PowerShell desktop session in STA mode.'
    }
    Assert-PvKdf
    # Load existing framework assemblies. This does not compile source code.
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [Windows.Forms.Application]::EnableVisualStyles()
    $resolved = if ($InitialPath) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InitialPath) }
    $script:pvState = @{ Path = $resolved; Data = $null; Keys = $null; Fingerprint = $null; Modal = $null
        Group = [guid]::Empty.ToString(); Activity = [Diagnostics.Stopwatch]::StartNew()
        ClipboardText = $null; ClipboardTimer = [Diagnostics.Stopwatch]::new() }
    $script:pvForm = [Windows.Forms.Form]::new()
    $timer = [Windows.Forms.Timer]::new()
    try {
        $script:pvForm.ClientSize = [Drawing.Size]::new(1000, 620)
        $script:pvForm.MinimumSize = [Drawing.Size]::new(820, 440)
        $script:pvForm.StartPosition = 'CenterScreen'
        $script:pvForm.KeyPreview = $true
        $script:pvForm.add_KeyDown({
            param($Sender, $EventArgs)
            Update-PvActivity
            if ($EventArgs.Control -and $EventArgs.KeyCode -eq 'L' -and $script:pvState.Data) {
                Lock-PvWindow
                $EventArgs.SuppressKeyPress = $true
            }
            if ($EventArgs.Control -and $EventArgs.KeyCode -eq 'F' -and $script:pvState.Data) {
                [void]$script:pvSearch.Focus()
                $script:pvSearch.SelectAll()
                $EventArgs.SuppressKeyPress = $true
            }
            if ($EventArgs.Control -and $EventArgs.KeyCode -in 'U', 'B' -and $script:pvState.Data) {
                $EventArgs.SuppressKeyPress = $true
                $field = if ($EventArgs.KeyCode -eq 'U') { 'Username' } else { 'Password' }
                try { Copy-PvEntryValue $field } catch { Show-PvError $_.Exception.Message }
            }
        })
        $layout = [Windows.Forms.TableLayoutPanel]::new()
        $layout.Dock = 'Fill'
        $layout.ColumnCount = 1
        $layout.RowCount = 3
        [void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
        [void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
        [void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
        $script:pvForm.Controls.Add($layout)
        $top = [Windows.Forms.FlowLayoutPanel]::new()
        $top.AutoSize = $true
        $top.Dock = 'Fill'
        $layout.Controls.Add($top, 0, 0)
        $script:pvCreate = New-PvToolbarButton $top 'New vault' { Select-PvVault -Create }
        $script:pvOpen = New-PvToolbarButton $top 'Open vault' { Select-PvVault }
        $script:pvUsePath = New-PvToolbarButton $top 'Unlock' { Open-PvWindowVault $script:pvState.Path }
        $script:pvLock = New-PvToolbarButton $top 'Lock' { Lock-PvWindow }
        $script:pvWorkspace = [Windows.Forms.TableLayoutPanel]::new()
        $script:pvWorkspace.Dock = 'Fill'
        $script:pvWorkspace.ColumnCount = 1
        $script:pvWorkspace.RowCount = 3
        [void]$script:pvWorkspace.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
        [void]$script:pvWorkspace.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
        [void]$script:pvWorkspace.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
        $layout.Controls.Add($script:pvWorkspace, 0, 1)
        $actions = [Windows.Forms.FlowLayoutPanel]::new()
        $actions.Dock = 'Fill'
        $actions.AutoSize = $true
        $script:pvWorkspace.Controls.Add($actions, 0, 0)
        [void](New-PvToolbarButton $actions 'New entry' { Edit-PvEntry })
        [void](New-PvToolbarButton $actions 'Edit entry' { $item = Get-PvSelectedEntry; if ($item) { Edit-PvEntry $item } })
        [void](New-PvToolbarButton $actions 'Copy username' { Copy-PvEntryValue Username })
        [void](New-PvToolbarButton $actions 'Copy password' { Copy-PvEntryValue Password })
        [void](New-PvToolbarButton $actions 'Delete entry' { Remove-PvSelection })
        [void](New-PvToolbarButton $actions 'New group' { Edit-PvGroup })
        [void](New-PvToolbarButton $actions 'Rename group' { $item = Get-PvSelectedGroup; if ($item) { Edit-PvGroup $item } })
        [void](New-PvToolbarButton $actions 'Delete group' { Remove-PvSelection -Group })
        [void](New-PvToolbarButton $actions 'Settings' { Edit-PvPreferences })
        [void](New-PvToolbarButton $actions 'Change passphrase' { Change-PvPassphrase })
        $searchRow = [Windows.Forms.FlowLayoutPanel]::new()
        $searchRow.Dock = 'Fill'
        $searchRow.AutoSize = $true
        $searchLabel = [Windows.Forms.Label]::new()
        $searchLabel.Text = 'Search vault'
        $searchLabel.AutoSize = $true
        $searchRow.Controls.Add($searchLabel)
        $script:pvSearch = [Windows.Forms.TextBox]::new()
        $script:pvSearch.Width = 320
        $script:pvSearch.AccessibleName = 'Search vault'
        $script:pvSearch.add_TextChanged({ Update-PvEntries })
        $searchRow.Controls.Add($script:pvSearch)
        $script:pvWorkspace.Controls.Add($searchRow, 0, 1)
        $split = [Windows.Forms.SplitContainer]::new()
        $split.Dock = 'Fill'
        $split.Width = 1000
        $split.SplitterDistance = 230
        $script:pvWorkspace.Controls.Add($split, 0, 2)
        $script:pvTree = [Windows.Forms.TreeView]::new()
        $script:pvTree.Dock = 'Fill'
        $script:pvTree.AccessibleName = 'Vault groups'
        $script:pvTree.add_AfterSelect({
            param($Sender, $EventArgs)
            $script:pvState.Group = $EventArgs.Node.Tag
            Update-PvEntries
        })
        $split.Panel1.Controls.Add($script:pvTree)
        $script:pvEntries = [Windows.Forms.ListView]::new()
        $script:pvEntries.Dock = 'Fill'
        $script:pvEntries.View = 'Details'
        $script:pvEntries.FullRowSelect = $true
        $script:pvEntries.MultiSelect = $false
        $script:pvEntries.AccessibleName = 'Vault entries'
        [void]$script:pvEntries.Columns.Add('Title', 220)
        [void]$script:pvEntries.Columns.Add('Username', 180)
        [void]$script:pvEntries.Columns.Add('URL', 250)
        $script:pvEntries.add_DoubleClick({
            $item = Get-PvSelectedEntry
            if ($item) { try { Edit-PvEntry $item } catch { Show-PvError $_.Exception.Message } }
        })
        $split.Panel2.Controls.Add($script:pvEntries)
        $script:pvStatus = [Windows.Forms.Label]::new()
        $script:pvStatus.AutoSize = $true
        $layout.Controls.Add($script:pvStatus, 0, 2)
        Add-PvActivityHandlers $script:pvForm
        $timer.Interval = 500
        $timer.add_Tick({
            $state = $script:pvState
            if ($state.Data -and $state.Activity.Elapsed.TotalMinutes -ge $state.Data.Preferences.LockMinutes) {
                Lock-PvWindow -Idle
            } elseif ($state.Data -and $state.ClipboardTimer.IsRunning -and
                      $state.ClipboardTimer.Elapsed.TotalSeconds -ge $state.Data.Preferences.ClipboardSeconds) {
                if (-not (Clear-PvClipboard)) { $script:pvStatus.Text = 'Clipboard cleanup failed.' }
            }
        })
        Update-PvView
        $timer.Start()
        [void]$script:pvForm.ShowDialog()
    } finally {
        $timer.Dispose()
        [void](Clear-PvClipboard)
        Clear-PvKeys $script:pvState.Keys
        $script:pvState = $null
        $script:pvForm.Dispose()
        $script:pvForm = $script:pvWorkspace = $script:pvEntries = $script:pvTree = $script:pvSearch = $null
        $script:pvStatus = $script:pvCreate = $script:pvOpen = $script:pvUsePath = $script:pvLock = $null
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    Start-PvWindow $VaultPath
}
