$base = "http://localhost:3000"

function Call($method, $path, $token, $body) {
  $a = @("-s", "-X", $method, "$base$path", "-w", '\n%{http_code}')
  if ($token) { $a += @("-H", "Authorization: Bearer $token") }
  if ($body) {
    $f = [System.IO.Path]::GetTempFileName()
    ($body | ConvertTo-Json -Compress) | Set-Content -Path $f -Encoding ascii
    $a += @("-H", "Content-Type: application/json", "-d", "@$f")
  }
  $out = @(& curl.exe @a)
  $status = $out[-1]
  $text = if ($out.Count -gt 1) { $out[0..($out.Count - 2)] -join "" } else { "" }
  [pscustomobject]@{ Status = [int]$status; Body = $text }
}

function Check($label, $expected, $r) {
  $mark = if ($r.Status -eq $expected) { "OK   " } else { "GAGAL" }
  Write-Host ("{0} {1} (harapan {2}, hasil {3})" -f $mark, $label, $expected, $r.Status)
}

Check "GET /notes tanpa token" 401 (Call "GET" "/notes" $null $null)

$pw = "Pass12345!"
Check "Register user1" 201 (Call "POST" "/register" $null @{ email = "user1@example.com"; password = $pw })
Check "Register user2" 201 (Call "POST" "/register" $null @{ email = "user2@example.com"; password = $pw })
Check "Register password pendek" 400 (Call "POST" "/register" $null @{ email = "user3@example.com"; password = "abc" })

$t1 = ((Call "POST" "/login" $null @{ email = "user1@example.com"; password = $pw }).Body | ConvertFrom-Json).token
$t2 = ((Call "POST" "/login" $null @{ email = "user2@example.com"; password = $pw }).Body | ConvertFrom-Json).token

$adminEmail = Read-Host "Email admin (dari .env)"
$sec = Read-Host "Password admin (dari .env)" -AsSecureString
$adminPass = [System.Net.NetworkCredential]::new("", $sec).Password
$ta = ((Call "POST" "/login" $null @{ email = $adminEmail; password = $adminPass }).Body | ConvertFrom-Json).token

Check "GET /admin/users dengan token user" 403 (Call "GET" "/admin/users" $t1 $null)
Check "GET /admin/users dengan token admin" 200 (Call "GET" "/admin/users" $ta $null)

$note = Call "POST" "/notes" $t1 @{ title = "Catatan user1"; content = "Isi catatan" }
Check "POST /notes oleh user1" 201 $note
$id = ($note.Body | ConvertFrom-Json).id

Check "GET catatan user1 oleh user2" 403 (Call "GET" "/notes/$id" $t2 $null)
Check "GET catatan user1 oleh user1" 200 (Call "GET" "/notes/$id" $t1 $null)
Check "POST /logout user1" 200 (Call "POST" "/logout" $t1 $null)
Check "GET /notes dengan token setelah logout" 401 (Call "GET" "/notes" $t1 $null)