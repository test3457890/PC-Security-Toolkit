# Diagnostic Bundle.ps1 - pure helpers for the "Report a Bug" diagnostic file.
# The server collects logs, these functions remove personal data and secrets and write
# the summary text. No OS queries, no network, no changes.
# Tested with fake data by Tests\Diagnostic Bundle Tests.ps1.

# Replace names, paths and secrets in log text before it goes into a file the user may email.
#   $Pairs:  list of @(find, replaceWith) for user name, PC name, profile path, Wi-Fi name.
#   $Secrets: exact strings that must never appear (for example the server's session token).
function Get-RedactedText([string]$Text, $Pairs, [string[]]$Secrets) {
    if (-not $Text) { return '' }
    foreach ($s in @($Secrets)) { if ($s -and $s.Length -ge 8) { $Text = $Text.Replace($s, '[TOKEN REMOVED]') } }
    foreach ($p in @($Pairs)) {
        if ($p -and $p[0] -and ([string]$p[0]).Length -ge 3) {
            $Text = [regex]::Replace($Text, [regex]::Escape([string]$p[0]), [string]$p[1], 'IgnoreCase')
        }
    }
    # API keys and bearer tokens.
    $Text = [regex]::Replace($Text, '(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{12,}', '$1 [KEY REMOVED]')
    $Text = [regex]::Replace($Text, '\b(sk|pk|rk)-[A-Za-z0-9_-]{16,}', '[KEY REMOVED]')
    $Text = [regex]::Replace($Text, '(?i)(x-toolkit-token|x-api-key|api[_-]?key|token|secret)(["'']?\s*[:=]\s*["'']?)[A-Za-z0-9._~+/=-]{8,}', '$1$2[REMOVED]')
    # Passwords typed into anything that got logged.
    $Text = [regex]::Replace($Text, '(?i)(pass(word|code|phrase)?|pwd)(["'']?\s*[:=]\s*["'']?)[^\s"'',;]+', '$1$3[REMOVED]')
    # Email addresses, except the toolkit's own support address.
    $Text = [regex]::Replace($Text, '(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', {
        param($m) if ($m.Value -ieq 'techtipsalwaysoutside@protonmail.com') { $m.Value } else { '[EMAIL REMOVED]' }
    })
    return $Text
}

# Keep the end of long text (the most recent lines matter most).
function Get-TailText([string]$Text, [int]$MaxChars = 200000) {
    if (-not $Text -or $Text.Length -le $MaxChars) { return $Text }
    return "...(older lines cut)...`r`n" + $Text.Substring($Text.Length - $MaxChars)
}

# The README that opens the bundle: what happened, the environment, and what is inside.
function Get-DiagnosticSummaryText([string]$Kind, [string]$Title, [string]$Notes, $Environment, [string[]]$Files) {
    $k = if ($Kind -in @('Bug Report', 'Suggestion', 'Theme Feedback')) { $Kind } else { 'Bug Report' }
    $t = if ($Title) { $Title.Trim() } else { '(no summary)' }
    $n = if ($Notes) { $Notes.Trim() } else { '(no details entered)' }
    $lines = @(
        'PC Security Toolkit - diagnostic file',
        '=====================================',
        "Type:    $k",
        "Summary: $t",
        '',
        'What happened:',
        $n,
        '',
        'Environment:'
    )
    foreach ($key in @($Environment.Keys | Sort-Object)) { $lines += ('  {0}: {1}' -f $key, $Environment[$key]) }
    $lines += @('', 'Files in this bundle:')
    foreach ($f in @($Files)) { $lines += "  - $f" }
    $lines += @('',
        'Privacy: your user name, PC name, profile folder, Wi-Fi name, email addresses,',
        'passwords, API keys and the session token were replaced before this file was made.',
        'Nothing was sent anywhere. You choose whether to attach it to an email.')
    return ($lines -join "`r`n")
}
