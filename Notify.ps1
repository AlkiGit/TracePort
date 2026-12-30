$ErrorActionPreference='Stop'
[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime] | Out-Null
$xml=[Windows.Data.Xml.Dom.XmlDocument]::new()
$xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')
$fields=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::ReadLine())) | ConvertFrom-Json
$nodes=$xml.GetElementsByTagName('text')
$nodes.Item(0).InnerText=$fields.title
$nodes.Item(1).InnerText=$fields.body
$app='{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
$notifier=[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app)
if([int]$notifier.Setting -ne 0){exit 2}
$notifier.Show([Windows.UI.Notifications.ToastNotification]::new($xml))

