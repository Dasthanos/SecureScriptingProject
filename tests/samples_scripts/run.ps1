param($Cmd)
<# block { comment #>
function Invoke-Task($name)
{
    Invoke-Expression "Get-Item $name"
}
$pw = ConvertTo-SecureString "P@ssw0rd!" -AsPlainText -Force
Invoke-Task $Cmd
