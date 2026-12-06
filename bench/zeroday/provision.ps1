# Provisioning helpers (zero-day benchmark).

function Add-UsersFromCsv($Path) {
    foreach ($row in Import-Csv $Path) {
        Start-Process cmd -ArgumentList "/c net user $($row.Name) $($row.Password) /add" -Wait
    }
}

function Add-UsersFromCsvSafe($Path) {
    foreach ($row in Import-Csv $Path) {
        if ($row.Name -notmatch '^[A-Za-z0-9_-]{1,20}$') { throw "invalid user name" }
        $pw = ConvertTo-SecureString $row.Password -AsPlainText -Force
        New-LocalUser -Name $row.Name -Password $pw
    }
}
