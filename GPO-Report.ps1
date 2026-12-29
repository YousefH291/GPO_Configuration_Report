#requires -Version 5.1

<#
.SYNOPSIS
Read-only, self-contained HTML GPO inventory for ylab.local.

.DESCRIPTION
Includes GPO metadata, status, links, delegation/security-filtering
summary, WMI filter, per-GPO native Microsoft HTML configuration
report, and warnings.

GPO HTML is embedded in the single output file.
No external dependencies are required for viewing the HTML report.

Site links and full low-level ACLs may need additional investigation.

Created by YH with the help of AI
#>


# You need to change your domain 
[CmdletBinding()]
param(
    [string]$Domain = 'ylab.local',

    [string]$OutputPath = (
        Join-Path (Get-Location) 'YLab-Full-GPO-Report.html'
    )
)

$ErrorActionPreference = 'Stop'

Import-Module GroupPolicy -ErrorAction Stop
Import-Module ActiveDirectory -ErrorAction Stop

$ad = Get-ADDomain -Identity $Domain -ErrorAction Stop

if ($ad.DNSRoot -ne $Domain) {
    throw "Domain mismatch: $($ad.DNSRoot)"
}


# ============================================================
# HTML ENCODING FUNCTION
# ============================================================

function ConvertTo-HtmlEncoded([object]$Value) {

    if ($null -eq $Value) {
        return ''
    }

    return [System.Net.WebUtility]::HtmlEncode(
        [string]$Value
    )
}


# ============================================================
# HTML TABLE FUNCTIONS
# ============================================================

function Cell([object]$Value) {

    return '<td>' +
        (ConvertTo-HtmlEncoded $Value) +
        '</td>'

}


function Rows(
    [object[]]$Items,
    [string[]]$Columns
) {

    $s = [System.Text.StringBuilder]::new()

    [void]$s.Append('<table><thead><tr>')

    foreach ($c in $Columns) {

        [void]$s.Append(
            '<th>' +
            (ConvertTo-HtmlEncoded $c) +
            '</th>'
        )

    }

    [void]$s.Append('</tr></thead><tbody>')

    foreach ($item in $Items) {

        [void]$s.Append('<tr>')

        foreach ($c in $Columns) {

            [void]$s.Append(
                (Cell $item.$c)
            )

        }

        [void]$s.Append('</tr>')

    }

    [void]$s.Append('</tbody></table>')

    return $s.ToString()
}


# ============================================================
# COLLECT ALL GPOs
# ============================================================

$gpos = @(
    Get-GPO -All -Domain $Domain |
        Sort-Object DisplayName
)

$inventory = [System.Collections.Generic.List[object]]::new()

$links = [System.Collections.Generic.List[object]]::new()

$issues = [System.Collections.Generic.List[object]]::new()

$sections = [System.Text.StringBuilder]::new()


# ============================================================
# PROCESS EACH GPO
# ============================================================

foreach ($gpo in $gpos) {

    Write-Host "Reading $($gpo.DisplayName)" -ForegroundColor Cyan

    $guid = $gpo.Id.ToString()

    $gpoLinks = @()

    $nativeHtml = ''

    $xml = $null


    # --------------------------------------------------------
    # GET GPO XML REPORT
    # --------------------------------------------------------

    try {

        [xml]$xml = Get-GPOReport `
            -Guid $gpo.Id `
            -Domain $Domain `
            -ReportType Xml `
            -ErrorAction Stop

        $gpoLinks = @(
            $xml.GPO.LinksTo |
                Where-Object { $_ }
        )

    }
    catch {

        $issues.Add(
            [pscustomobject]@{
                GPO     = $gpo.DisplayName
                Finding = 'Unable to retrieve XML settings'
                Detail  = $_.Exception.Message
            }
        )

    }


    # --------------------------------------------------------
    # GET NATIVE MICROSOFT HTML REPORT
    # --------------------------------------------------------

    try {

        $nativeHtml = [string](
            Get-GPOReport `
                -Guid $gpo.Id `
                -Domain $Domain `
                -ReportType Html `
                -ErrorAction Stop
        )

    }
    catch {

        $issues.Add(
            [pscustomobject]@{
                GPO     = $gpo.DisplayName
                Finding = 'Unable to retrieve HTML settings'
                Detail  = $_.Exception.Message
            }
        )

    }


    # --------------------------------------------------------
    # GET GPO PERMISSIONS
    # --------------------------------------------------------

    $permissionRows = [System.Collections.Generic.List[object]]::new()

    try {

        foreach (
            $perm in @(
                Get-GPPermission `
                    -Guid $gpo.Id `
                    -Domain $Domain `
                    -All `
                    -ErrorAction Stop
            )
        ) {

            $permissionRows.Add(
                [pscustomobject]@{
                    Principal  = $perm.Trustee.Name
                    Type       = $perm.Trustee.SidType
                    Permission = $perm.Permission
                    Inherited  = $perm.Inherited
                }
            )

        }

    }
    catch {

        $issues.Add(
            [pscustomobject]@{
                GPO     = $gpo.DisplayName
                Finding = 'Unable to read GPO permissions'
                Detail  = $_.Exception.Message
            }
        )

    }


    # --------------------------------------------------------
    # WMI FILTER
    # --------------------------------------------------------

    $wmi = if ($gpo.WmiFilter) {
        $gpo.WmiFilter.Name
    }
    else {
        'None'
    }


    # --------------------------------------------------------
    # INVENTORY
    # --------------------------------------------------------

    $inventory.Add(
        [pscustomobject]@{
            Name     = $gpo.DisplayName
            Guid     = $guid
            Status   = $gpo.GpoStatus
            Owner    = $gpo.Owner
            Created  = $gpo.CreationTime
            Modified = $gpo.ModificationTime
            Links    = $gpoLinks.Count
            WMI      = $wmi
        }
    )


    # --------------------------------------------------------
    # GPO LINKS
    # --------------------------------------------------------

    foreach ($link in $gpoLinks) {

        $links.Add(
            [pscustomobject]@{
                GPO      = $gpo.DisplayName
                Target   = $link.SOMPath
                Enabled  = $link.Enabled
                Enforced = $link.NoOverride
            }
        )

    }


    # --------------------------------------------------------
    # IDENTIFY UNLINKED GPOs
    # --------------------------------------------------------

    if ($gpoLinks.Count -eq 0) {

        $issues.Add(
            [pscustomobject]@{
                GPO     = $gpo.DisplayName
                Finding = 'No links in GPO XML report'
                Detail  = 'May be unlinked; confirm site links separately.'
            }
        )

    }


    # --------------------------------------------------------
    # GPO METADATA
    # --------------------------------------------------------

    $meta = @(
        [pscustomobject]@{
            Name     = $gpo.DisplayName
            Guid     = $guid
            Status   = $gpo.GpoStatus
            Owner    = $gpo.Owner
            Created  = $gpo.CreationTime
            Modified = $gpo.ModificationTime
            Links    = $gpoLinks.Count
            WMI      = $wmi
        }
    )


    # --------------------------------------------------------
    # BUILD PER-GPO HTML SECTION
    # --------------------------------------------------------

    [void]$sections.Append(
        '<details class="gpo"><summary>' +
        (ConvertTo-HtmlEncoded $gpo.DisplayName) +
        '</summary>'
    )


    # Metadata

    [void]$sections.Append(
        '<h3>Metadata</h3>' +
        (Rows $meta @(
            'Name',
            'Guid',
            'Status',
            'Owner',
            'Created',
            'Modified',
            'Links',
            'WMI'
        ))
    )


    # Links

    $linkData = @(
        foreach ($l in $gpoLinks) {

            [pscustomobject]@{
                Target   = $l.SOMPath
                Enabled  = $l.Enabled
                Enforced = $l.NoOverride
            }

        }
    )

    [void]$sections.Append(
        '<h3>GPO links</h3>' +
        (Rows $linkData @(
            'Target',
            'Enabled',
            'Enforced'
        ))
    )


    # Permissions

    [void]$sections.Append(
        '<h3>Permissions and security filtering</h3>' +
        '<p class="hint">' +
        'GpoApply indicates Apply Group Policy. ' +
        'Other levels are delegation. ' +
        'This is a GPMC permission summary, not a full ACE-level ACL dump.' +
        '</p>'
    )

    [void]$sections.Append(
        (Rows @($permissionRows.ToArray()) @(
            'Principal',
            'Type',
            'Permission',
            'Inherited'
        ))
    )


    # --------------------------------------------------------
    # EMBED NATIVE GPO HTML REPORT
    # --------------------------------------------------------

    [void]$sections.Append(
        '<h3>All configured settings (native GPMC report)</h3>'
    )

    if ($nativeHtml) {

        [void]$sections.Append(
            '<iframe loading="lazy" ' +
            'title="GPO settings" ' +
            'sandbox="allow-same-origin" ' +
            'srcdoc="' +
            (ConvertTo-HtmlEncoded $nativeHtml) +
            '"></iframe>'
        )

    }
    else {

        [void]$sections.Append(
            '<p>Settings report unavailable. See findings.</p>'
        )

    }

    [void]$sections.Append('</details>')

}


# ============================================================
# SUMMARY STATISTICS
# ============================================================

$stats = @(

    [pscustomobject]@{
        Metric = 'Total GPOs'
        Value  = $gpos.Count
    }

    [pscustomobject]@{
        Metric = 'GPOs with at least one reported link'
        Value  = @(
            $inventory | Where-Object Links -gt 0
        ).Count
    }

    [pscustomobject]@{
        Metric = 'GPOs with WMI filter'
        Value  = @(
            $inventory | Where-Object WMI -ne 'None'
        ).Count
    }

    [pscustomobject]@{
        Metric = 'Reported link records'
        Value  = $links.Count
    }

    [pscustomobject]@{
        Metric = 'Findings / collection warnings'
        Value  = $issues.Count
    }

)


# ============================================================
# HTML CSS STYLING
# ============================================================

$css = @'
<style>

:root {
    font-family: Segoe UI, Arial, sans-serif;
    color: #17233b;
    background: #f5f7fb;
}

body {
    margin: 0 auto;
    max-width: 1500px;
    padding: 26px;
}

header {
    background: #17345c;
    color: white;
    padding: 26px;
    border-radius: 12px;
}

h1 {
    margin: 0 0 10px;
}

h2 {
    margin-top: 32px;
}

h3 {
    margin: 22px 0 8px;
}

p {
    line-height: 1.5;
}

.card,
details {
    background: white;
    border: 1px solid #dbe2ed;
    border-radiusx 0;
    padding: 18px;
    box-shadow: 0 2px 6px #10243b10;
}

summary {
    font-weight: 700;
    cursor: pointer;
    padding: 5px;
}

table {
    border-collapse: collapse;
    width: 100%;
    font-size: 13px;
    margin: 12px 0;
    display: block;
    overflow-x: auto;
}

th,
td {
    text-align: left;
    padding: 9px 12px;
    border-bottom: 1px solid #e0e5ed;
    white-space: nowrap;
}

th {
    background: #eaf0f8;
}

iframe {
    width: 100%;
    height: 720px;
    border: 1px solid #c9d4e2;
    border-radius: 6px;
    background: white;
}

.hint {
    font-size: 13px;
    color: #52627c;
}

input {
    padding: 10px;
    border: 1px solid #9baac0;
    border-radius: 6px;
    width: min(100%, 420px);
}

@media (prefers-color-scheme: dark) {

    :root {
        color: #e9edf7;
        background: #121a28;
    }

    .card,
    details {
        background: #1e2b3e;
        border-color: #3c4c62;
    }

    th {
        background: #2e4058;
    }

    td,
    th {
        border-color: #3b4d62;
    }

    .hint {
        color: #b4c5dc;
    }

}

</style>
'@


# ============================================================
# GENERATE HTML REPORT
# ============================================================

$generated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'

$html = [System.Text.StringBuilder]::new()


# HTML Header

[void]$html.Append(
    '<!doctype html>' +
    '<html lang="en">' +
    '<head>' +
    '<meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>YLab Full GPO Report</title>' +
    $css +
    '</head>' +
    '<body>'
)


# Report Title

[void]$html.Append(
    '<header>' +
    '<h1>Group Policy Full Configuration Report</h1>' +
    '<div>Domain: ' +
    (ConvertTo-HtmlEncoded $Domain) +
    ' | Generated: ' +
    (ConvertTo-HtmlEncoded $generated) +
    '</div>' +
    '</header>'
)


# Summary

[void]$html.Append(
    '<section class="card">' +
    '<h2>Summary</h2>' +
    (Rows $stats @('Metric','Value')) +
    '</section>'
)


# GPO Inventory

[void]$html.Append(
    '<section class="card">' +
    '<h2>GPO inventory</h2>' +
    (Rows @($inventory.ToArray()) @(
        'Name',
        'Guid',
        'Status',
        'Owner',
        'Created',
        'Modified',
        'Links',
        'WMI'
    )) +
    '</section>'
)


# All GPO Links

[void]$html.Append(
    '<section class="card">' +
    '<h2>All reported GPO links</h2>' +
    (Rows @($links.ToArray()) @(
        'GPO',
        'Target',
        'Enabled',
        'Enforced'
    )) +
    '</section>'
)


# Findings

[void]$html.Append(
    '<section class="card">' +
    '<h2>Collection findings</h2>' +
    (Rows @($issues.ToArray()) @(
        'GPO',
        'Finding',
        'Detail'
    )) +
    '</section>'
)


# Per-GPO Details

[void]$html.Append(
    '<h2>Per-GPO details</h2>' +
    '<p class="hint">' +
    'Expand a GPO to inspect metadata, links, permissions, ' +
    'and every setting rendered by Microsoft Get-GPOReport.' +
    '</p>'
)

[void]$html.Append(
    $sections.ToString()
)


# Footer

[void]$html.Append(
    '<footer class="hint">' +
    'Read-only snapshot. ' +
    'GPO configuration does not prove client-side application. ' +
    'For actual resultant policy, collect gpresult / RSoP ' +
    'from the target client. ' +
    'Site link completeness and cross-DC replication ' +
    'are not verified by this report.' +
    '</footer>' +
    '</body>' +
    '</html>'
)


# ============================================================
# SAVE HTML FILE
# ============================================================

$fullPath = [System.IO.Path]::GetFullPath($OutputPath)

[System.IO.File]::WriteAllText(
    $fullPath,
    $html.ToString(),
    [System.Text.UTF8Encoding]::new($false)
)

Write-Host "HTML report saved: $fullPath" -ForegroundColor Green

Write-Host (
    "GPOs: $($gpos.Count) | " +
    "Links: $($links.Count) | " +
    "Warnings: $($issues.Count)"
)
