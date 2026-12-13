# Lazy-Security-Admin-Tools

[English](README.md) | Svenska

En samling skript för administration av Active Directory och Windows. Den här guiden beskriver hälsorapporten och dess konfiguration på svenska. Den [engelska README-filen](README.md) är den primära dokumentationen och innehåller även utförliga brandväggs-, test- och schemaläggningsexempel.

## Innehåll

| Skript | Beskrivning |
|---|---|
| [`Get-EnvironmentHealth.ps1`](Get-EnvironmentHealth.ps1) | Samlar in en skrivskyddad hälsorapport för AD, servrar och Configuration Manager. |
| [`New-EnvironmentHealthDashboard.ps1`](New-EnvironmentHealthDashboard.ps1) | Visar rapporten som en fristående HTML-instrumentpanel. |
| [`LazySecurityAdminTool.ps1`](LazySecurityAdminTool.ps1) | WPF med DC-tiles, enhetshälsa, separata Server-/Client-flikar och loggar samt sparade OU-val och inställningar. |
| [`Set-EnvironmentHealthLogo.ps1`](Set-EnvironmentHealthLogo.ps1) | Krypterar en PNG-logotyp och lagrar den i XML-konfigurationen. |

## LazySecurityAdminTool (WPF)

Starta på en domänansluten Windows-dator med **Windows PowerShell 5.1**, STA och RSAT-modulen ActiveDirectory:

```powershell
powershell.exe -NoProfile -STA -File .\LazySecurityAdminTool.ps1
```

Behåll skriptet tillsammans med `Get-EnvironmentHealth.ps1` och katalogerna `checks` och `vendor`. Fönstret har fem flikar: **Active Directory**, **Server**, **Client**, **Manual updates** och **Configuration**.

**Manual updates** bäddar in Windows Manual Offline Update Tool. Klicka på **Load local update manager** för att öppna funktionerna. **Alla åtgärder gäller datorn där verktyget körs**, aldrig vald Server/Client. Inläsning startar ingen sökning eller installation. Starta LazySecurityAdminTool **som administratör** för offline-sökning, installation, avinstallation och rensning; köhantering och nedladdning fungerar utan höjda rättigheter. Programmet begär inte automatisk höjning.

Fliken stöder offline-sökning med `wsusscn2.cab`, valda nedladdningar från Microsoft CDN eller WSUS-innehållslager (med CDN-reserv), flyttbar nedladdningskö, installation, inventering/avinstallation och rensning. **Scan & Install** kräver bekräftelse innan den automatiska sekvensen börjar. Installation/avinstallation och rensning kräver också bekräftelse; rensning kan ta bort uppdateringsfiler/cache och förhindra avinstallation av ersatta uppdateringar. **ResetBase gör installerade uppdateringar permanenta.** Ursprungsversionens valfria tvingade Windows 10 22H2-uppgradering finns kvar med riskvarning och stöds inte på LTSC. Sökningen kan ta 5–40 minuter och kan inte avbrytas förrän Windows Update Agent återkommer. Fönstret kan inte stängas under en uppdateringsåtgärd.

Första kataloghämtningen kan vara 400–600 MB. En befintlig katalog kan väljas med **Browse**; annars kan katalogen laddas ned/uppdateras. Katalog, uppdateringar, loggar, installationsstatus, WSUS-inställningar och `download-queue.json` sparas i `%LOCALAPPDATA%\LazySecurityAdminTool\WinManUpdateTool1`. Flytta kön genom att kopiera katalogen till motsvarande sökväg på en online-dator och `Updates` tillbaka till måldatorn. Paket med hash i filnamnet verifieras med SHA-1 enligt ursprungsverktyget; kontrollera paket och policy för din miljö. Modulen bygger på [WinManUpdateTool1](https://github.com/AfanasievAA/WinManUpdateTool1), revision `8279a918cb4984cb4e7a5ef6fa5e31340927ec03`; MIT-licensen finns i `vendor/WinManUpdateTool1/LICENSE`. Lokala ändringar bäddar in gränssnittet, validerar kön och kräver bekräftelse för den kombinerade åtgärden.

- **Active Directory**: **Check domain controllers** hittar alla domänkontrollanter i aktuell domän och kör insamlarens katalogkontroller (tillgänglighet, replikering, DNS, SYSVOL/NETLOGON, DFSR och tid) en gång per DC parallellt. Varje DC får en tile med allvarligaste status, plats, GC/RODC och FSMO-roller. Resultat som inte hör till en enskild DC, till exempel domänens SRV-poster, visas i tilen **Domain-wide**. Klicka på en tile för att filtrera och på **Show all results** för att återställa.
- **Devices**: AD-bläddring och tiles för flera enheter enligt nedan. **Open selected device** skickar Windows Server-enheter till **Server** och andra enheter till **Client**.
- **Server** och **Client**: skriv ett datornamn eller välj från respektive sparad OU och klicka **Get status**. Flikarna behåller separata val, resultat och loggar. Ett namnbyte rensar gamla data endast i den fliken. **Refresh OU list** läser om båda listorna. Enheten testas först mot WinRM TCP 5985; om den är offline visas bara ett fel i `Device online check`. Annars visas tiles för **Windows update** (väntande uppdateringar från Windows Update-agenten samt installerade hotfixar; `Warning` vid väntande uppdateringar eller om senaste daterade uppdatering är äldre än 45 dagar), **Reboot time** (senaste start, upptid och väntande omstart från CBS, Windows Update, filnamnsbyten och Configuration Manager-klienten; `Warning` över 30 dagar eller vid väntande omstart), **Installed applications** (datorgemensamma 64/32-bitars avinstallationsposter i registret; per-användar- och Store-appar ingår inte), **OS version** (namn, version och build.UBR) och **Device model** (tillverkare, modell, serienummer, BIOS, minne). Klicka på en tile för data i tabellform. Windows Update-agentens sökning kan nekas via fjärrkörning; tilen blir då `Partial` men installerade hotfixar visas.
  - Under tiles finns **Restart** och **Shutdown** (bekräftelse krävs) samt **Event viewer**, som öppnar Windows händelsevisare mot enheten. Knapparna aktiveras när WinRM-testet lyckas; åtgärderna kräver även rätt behörighet och brandväggsåtkomst.
  - **Get status** aktiverar tillgängliga loggmappar: **CM logs** (`\\enhet\C$\Windows\CCM\Logs`), **Software logs** (`\\enhet\C$\Windows\Logs\Software`, standard för PSAppDeployToolkit) och **Windows logs** (`\\enhet\C$\Windows\Logs`, inklusive undermappar). Knapparna öppnar ett fönster med `.log`/`.lo_`/`.txt`-filer, nyaste först. Välj fil och klicka **Show log** för en tabell, eller öppna mappen i Explorer. CMTrace-poster tolkas med typ; vanliga textrader klassas utifrån nyckelord. Filtrera med text eller **Warnings and errors only**; fel visas röda och varningar gula. Filer läses utan att låsa skrivande process och för stora loggar visas endast de sista 10 MB. Loggåtkomst kräver administrativ resurs (`C$`, SMB 445); tider visas som enheten skrev dem.

Klicka på **Browse AD**, expandera aktuell domän och välj domänen, en OU eller en container (även `Computers`). **Load devices in selected scope** listar alla datorobjekt i hela det valda underträdet, inklusive klienter och inaktiverade konton. **Run health checks for loaded devices** uppdaterar inventeringen och testar först alla unika DNS-namn mot WinRM TCP 5985 (standard 1500 ms; ändra med `-OnlineTimeoutMs`). Endast enheter som svarar kontrolleras; enheter som är offline eller inte kan nås hoppas över och visas i tilen `Device online check`. En stängd port eller blockerande brandvägg räknas som offline. Objekt utan `DNSHostName` finns kvar i inventeringen och ger `Partial`, men kan inte fjärrkontrolleras. Ett tomt urval startar ingen insamling.

**Säkerhetskontroller för Server/Client:** **Get status** kör även insamling och uppmärksamhetsregler från [Joseph McEvoys Windows Security Health Dashboard](https://github.com/JosephMcEvoy/windows-security-health-dashboard), lokalt inkluderade från revision `2ef448cf10975ac51527d8676ebcef5a47ee7227` (v1.5.0, MIT). Inget laddas ned vid körning. Extraherad insamlare och regler finns i `checks/vendor/WindowsSecurityHealth.ps1`, med bibehållen licens i `checks/vendor/WindowsSecurityHealth.LICENSE`. Behåll hela `checks`-katalogen.

Båda flikarna får `Security - …`-tiles för Defender/ASR, brandvägg och öppna regler, AppLocker/WDAC/Device Guard, BitLocker/Secure Boot/TPM/UAC/LSA, SmartScreen/Smart App Control, Defender for Endpoint, PowerShell-loggning/v2, LAPS-policy, Exploit Protection, uppdateringsstatus, tjänster/schemalagda aktiviteter, identitet/inloggningar/lokala administratörer samt audit/GPO/MDM. Befintliga uppdaterings-, omstarts- och inventeringstiles finns kvar; fliken för flera enheter ändras inte.

En extra WinRM-förfrågan körs med aktuell användare efter onlinekontrollen. Administratörs-/läsbehörighet och berörda Windows-komponenter krävs. Händelser hämtas för sju dagar med källspecifika gränser (200 för källor som använder `MaxEvents`); vissa inventeringar har egna gränser/historik. Detta är triage, inte en fullständig revision. Klicka på en tile för fynd och tabellrader med Section/Record/Setting/Value. `Critical` blir `Error`, `Warning` blir `Warning`; informationsfynd och observationer utan compliance-bedömning visas som `Partial` för granskning. `Security - Collection coverage` visar insamlingsfel/saknade källor; `OK` där betyder endast källtäckning.

Saknade komponenter, nekad åtkomst och avstängda loggkanaler visas tydligt. Tomma händelsetabeller bevisar inte att audit är aktiverat. Inga inställningar ändras. Lokala anpassningar synliggör insamlingsfel, kontrollerar loggkanaler, använder returkoden från `nltest /sc_query` och undviker klientbedömning av secure channel/LAPS på DC:er. Viss GPO-/audit-texttolkning använder upstreams engelska fältnamn; granska rå GPO-utdata på lokaliserade system. LAPS-policy bevisar inte rotation/backup, och annat antivirus bedöms inte. Upstreams UI, export, baslinjejämförelse och åtgärder ingår inte.

Tiles sammanfattar samma kontroller som HTML-sidan och visar den allvarligaste statusen över alla mål: `Error`, `Warning`, `Partial`, `NotConfigured`, `OK`. Klicka på en tile för målresultat och på en rad för fullständiga data. Kategoriflikar, sorterbara kolumner och sökning finns; **Overview** visar avvikelser. **Devices** visar alla enheter med onlinestatus, senaste starttid, ledigt diskutrymme, senast installerade daterade uppdatering och antal uppdateringar. Gränssnittet har ljust tema och rundade hörn. **Clear filters** återställer även tile-filtret. Insamling och AD-bläddring sker utanför UI-tråden. Vänta tills körningen är klar innan fönstret stängs.

Kompakta tiles visar endast namn och status. Ett klick öppnar även detaljerna i ett separat fönster.

Verktyget använder aktuell användare och **aktuell domän**. Valet i AD-trädet avgränsar enhetsinventering och enhetskontroller, **inte domänövergripande kontroller** av exempelvis konton, gMSA och AD-hälsa. Klienter, inaktiverade konton och andra operativsystem filtreras inte bort; mål utan nödvändig åtkomst eller stöd kan ge felresultat. Samma behörigheter och brandväggskrav som för hälsorapporten gäller. Kontrollerna ändrar inga AD- eller enhetsinställningar; omstart och avstängning är uttryckliga åtgärder. Insamlarens vanliga lokala loggar skrivs fortfarande.

**Configuration**: klicka **Browse OUs in current domain**, expandera trädet och tilldela vald OU till **Server** eller **Client**. Domänen och containrar accepteras inte. Alla datorobjekt i OU:n och dess underträd listas utan OS-filter; välj därför lämpliga OU:er. Utan vald OU blir listan tom, och fel visas utan att sökningen utökas till hela domänen. Manuella datornamn fungerar fortfarande. AD-bläddringen för flera enheter behåller sitt eget urval.

Här kan även bakgrundsfärg för vald och ovald flikknapp (`#RRGGBB`) samt ett valfritt företagsnamn i fönstrets titel sparas. Äldre inställningsfiler får standardvärden för de nya alternativen.

Bakgrunden bakom tiles är lila (`#ede9fe`); statusfärgerna behålls. Färg, timeout och maximalt antal samtidiga kontroller för en enhet (1-64, standard 8) kan ändras i Configuration. Värdet 1 kör kontrollerna sekventiellt; högre värden ökar belastningen. Gränsen är separat från insamlarens `HealthOptions.ThrottleLimit`. **Save settings and refresh dropdowns** sparar båda OU-valen, färg, timeout, parallellitetsgräns, kryssrutan **Extended device security checks** och aktuella `HealthOptions` i `LazySecurityAdminTool.settings.xml` bredvid skriptet (PowerShell CLIXML). Mappen måste vara skrivbar. Inställningar läses och listor uppdateras vid start; fel vid inläsning eller sparande visas tydligt. Osparade ändringar används inte. Filen är lokal och git-ignorerad; lägg aldrig lösenord eller hemligheter i `HealthOptions`.

Insamlarens rapport-XML används inte. Valfria inställningar kan anges från en STA PowerShell-session. Explicita argument för `HealthOptions` och `OnlineTimeoutMs` ersätter sparade värden för den starten; klicka Save för att spara dem:

```powershell
.\LazySecurityAdminTool.ps1 -HealthOptions @{
    SccmProvider = 'sccm01.corp.example.com'
    SiteCode = 'ABC'
    LogServers = @('dc01.corp.example.com')
    ThrottleLimit = 8
}
```

`ConfigPath`, `Servers` och `DomainControllers` får inte anges via `HealthOptions`. Markera **Extended device security checks** för valfria brandväggs-, Defender-, SMB-, RDP- och LAPS-kontroller. Övriga valfria kontroller utan angivna inställningar behåller `NotConfigured`; det betyder inte godkänt.

Kör `tests/lazy-security-dashboard.Tests.ps1`, `tests/lazy-security-tabs.Tests.ps1`, `tests/lazy-security-device-checks.Tests.ps1` och `tests/lazy-security-configuration.Tests.ps1` med `powershell.exe -NoProfile -STA -File`. Testerna täcker AD-urval, offline-skip även för säkerhetskontroller, allvarlighetsgrader, saknade/nekade/avstängda säkerhetskällor, uppdateringar, loggar, XML och separata Server-/Client-listor. Windows-workflowen verifierar även riktiga WPF-kontroller och säkerhetstiles vid asynkront flikbyte. Live-kontroller kräver fortfarande rätt Windows-/domänmiljö och behörigheter.

## Hälsorapport

`Get-EnvironmentHealth.ps1` kontrollerar bland annat AD-replikering, DNS, domänkontrollanter, SYSVOL/NETLOGON och tidssynkronisering; privilegierade grupper och lokala administratörer; inaktuella privilegierade konton och tjänstekonton; certifikatens giltighet, förtroendekedja och återkallelse; Configuration Manager-säkerhetskopiering; Windows Update, tjänster och händelseloggar; diskutrymme och valfria kapacitetstrender; gMSA och privilegierade inloggningar.

Skriptet läser in kontrollerna från den intilliggande katalogen `checks`. Behåll katalogen tillsammans med huvudskriptet vid kopiering eller distribution. Komponenternas namn och funktioner finns i [den engelska komponentlistan](README.md#get-environmenthealthps1).

### Förutsättningar

- En domänansluten Windows-dator med Windows PowerShell 5.1 eller senare, RSAT-modulen ActiveDirectory och läsbehörighet i AD. PowerShell 7 krävs inte. Skriptet körs med aktuell användares behörigheter och ändrar ingen konfiguration.
- WinRM/PowerShell-fjärrkörning och behörighet att läsa certifikatlagret LocalMachine på varje server. gMSA-tester kräver även ActiveDirectory-modulen och behörighet att köra `Test-ADServiceAccount` på respektive värd.
- Fjärråtkomst via CIM/WMI till servrarna och Configuration Managers SMS Provider, inklusive läsbehörighet till webbplatsens namnrymd och statusmeddelanden.
- DNS-upplösning, AD-replikerings-cmdlets och behörighet att läsa lokala gruppmedlemskap, Windows Update-status och händelseloggar. Vid återkallelsekontroll online måste målservern kunna nå relevanta CRL-/OCSP-adresser.
- Läsbehörighet till säkerhetsloggen på varje angiven loggserver. Nödvändiga granskningsprinciper måste vara aktiverade och händelserna måste finnas kvar i loggen.

### Nätverk och brandvägg

Insamlaren är datorn som kör rapporten. Portarna nedan är **målportar**. Tillåt tillhörande svarstrafik och begränsa reglerna till godkända källor, mål och domänprofilen. Om NAT används, utgå från den källadress som målservern ser.

| Från insamlaren eller målservern | Mål och port | Användning |
|---|---|---|
| Insamlaren | Servrar och domänkontrollanter, TCP 5985 | WinRM och fjärrkontroller via PowerShell/CIM. |
| Insamlaren | Loggservrar och domänkontrollanter, TCP 135 samt dynamiska RPC-portar, normalt TCP 49152–65535 | Fjärråtkomst till händelseloggar. Aktivera tjänstespecifika regler för Remote Event Log där de behövs. TCP 135 ensamt räcker inte. |
| Insamlaren och gMSA-testvärdar | Relevanta domänkontrollanter, TCP 9389 | Active Directory Web Services (ADWS). |
| Insamlaren | Domänkontrollanter, TCP 445 | Åtkomst till SYSVOL och NETLOGON. |
| Insamlaren och fjärrvärdar | Konfigurerade DNS-servrar, UDP/TCP 53 | Namnuppslag och tjänsteidentifiering. |
| Insamlaren och fjärrvärdar | Autentiserings-/domäninfrastruktur, UDP/TCP 88 och vid behov 389 | Befintliga förutsättningar för Kerberos och domänidentifiering. |
| Certifikatservern | Certifikatens CRL-, OCSP- och AIA-adresser | Kontrollen sker på målservern; portarna beror på adresserna, vanligtvis TCP 80/443. |
| Servern som kontrolleras för uppdateringar | Konfigurerad WSUS eller Microsoft Update | Portar enligt miljön, ofta TCP 8530/8531 eller 80/443. |
| Insamlaren | Filserver, TCP 445 | Endast om rapport, logg eller kapacitetshistorik lagras på en nätverksresurs. |

Skriptet använder WinRM över HTTP på TCP 5985. Enbart TCP 5986 räcker inte utan motsvarande skriptändringar. Kerberos skyddar WinRM-meddelandenas innehåll; aktivera inte Basic-autentisering, okrypterade meddelanden eller breda TrustedHosts-undantag som brandväggslösning. Behåll miljöns befintliga regler för domäntjänster och replikering.

Mer information, inklusive avgränsade brandväggsregler och kontroller från insamlaren, finns i [den engelska brandväggsguiden](README.md#firewall-requirements-sources-and-destinations). Ett lyckat test av TCP 135 bevisar bara att RPC endpoint mapper kan nås. `Get-WinEvent -ComputerName` behöver även fungera över den dynamiska RPC-vägen; ett lokalt `Get-WinEvent` via `Invoke-Command` testar i stället WinRM.

### Kör rapporten

Anpassa servernamn, konton, mallar och sökvägar till miljön:

```powershell
$report = .\Get-EnvironmentHealth.ps1 `
    -Servers 'srv01.corp.example.com', 'srv02.corp.example.com' `
    -LogServers 'dc01.corp.example.com', 'dc02.corp.example.com', 'srv01.corp.example.com' `
    -EventCollectors 'wec01.corp.example.com' `
    -AdditionalPrivilegedGroups 'Server Admins','PKI Admins' `
    -CertificateAuthorities 'ca01.corp.example.com' `
    -ExpectedCertificateTemplates 'Corp-Workstation','Corp-Server' `
    -CapacityHistoryPath 'C:\ProgramData\EnvironmentHealth\capacity.json' `
    -GmsaTests @{ 'srv01.corp.example.com' = @('svcApp') } `
    -SccmProvider 'sccm01.corp.example.com' -SiteCode 'ABC'

$report | Select-Object Check, Target, Status, Detail | Format-Table -Wrap
$report | Where-Object { $_.Status -ne 'OK' } | Format-List
$report | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 'C:\Reports\environment-health.json'
```

Skapa rapportkatalogen först och begränsa åtkomsten: rapporter kan innehålla känsliga medlemskap, värdnamn och säkerhetshändelser. Utelämnade valfria mål kan ge `NotConfigured`; det betyder inte att kontrollen är godkänd. Varje resultat har `Check`, `Target`, `Status`, `Detail` och `Data`. `Warning` kräver granskning, `Error` betyder att insamlingen misslyckades och `Partial` att den kan vara ofullständig. Ett initieringsfel för AD stoppar skriptet; övriga kontrollfel returneras som resultat.

Datum i rapporter och loggar anges i UTC som `yyyy-MM-dd HH:mm`; sekunder utelämnas utan avrundning. Datum i externa händelsemeddelanden ändras inte. Se `Get-Help .\Get-EnvironmentHealth.ps1 -Full` för mer hjälp.

### XML-konfiguration och logotyp

Kopiera `EnvironmentHealth.example.xml` till en skyddad plats och anpassa värdena. Ta bort inställningar som inte används. XML-filen kan innehålla känsliga server- och kontonamn; bara logotypen är krypterad.

```powershell
New-Item -ItemType Directory -Path C:\Reports -Force | Out-Null
Copy-Item .\EnvironmentHealth.example.xml C:\Reports\EnvironmentHealth.xml
# Redigera C:\Reports\EnvironmentHealth.xml innan rapporten körs.
$report = .\Get-EnvironmentHealth.ps1 -ConfigPath C:\Reports\EnvironmentHealth.xml
$report | .\New-EnvironmentHealthDashboard.ps1 -ConfigPath C:\Reports\EnvironmentHealth.xml
```

Under `<Report>` används upprepade `<Value>` för listor. `DomainControllers` väljer domänkontrollanter i aktuell domän för katalogkontroller; utelämna den för automatisk identifiering. Ange domänkontrollanter separat i `LogServers` för säkerhetsloggar. `Servers`, `LogServers` och `EventCollectors` kan innehålla flera värden. `GmsaTests` kopplar varje `<Host name="...">` till ett eller flera `<Account>`; använd `<GmsaTests />` om inga tester behövs. Ange en `SccmProvider` och en `SiteCode` med tre tecken, eller utelämna båda. Även `AdditionalPrivilegedGroups`, `CertificateAuthorities`, `ExpectedCertificateTemplates` och `CriticalServices` använder upprepade `<Value>`. Övriga parametrar i tabellen nedan anges som enskilda element. Utelämnade värden får skriptets standardvärden; uttryckliga kommandoradsparametrar åsidosätter XML-värden.

### Valfria säkerhetskontroller för servrar

Fem extra kontroller är **avstängda som standard** och körs endast för servrar i `Servers`, även eventuella domänkontrollanter som anges där. Kontrollerna är skrivskyddade och använder PowerShell-fjärrkörning (WinRM) med rapportkontot. Kontot behöver behörighet att läsa brandväggsprofiler, Defender, SMB-inställningar, registret och datorrollen på målet. Nödvändiga Windows-cmdlets och hanteringskomponenter måste finnas på målservern. Saknade eller misslyckade frågor redovisas och antas inte vara godkända. Den mer omfattande [ServerSecurityAudit](https://github.com/DambergC/ServerSecurityAudit) förblir separat.

Aktivera gruppen genom att ändra värdet under `<Report>`:

```xml
<ServerSecurityChecks>true</ServerSecurityChecks>
```

Eller kör `.\Get-EnvironmentHealth.ps1 -Servers 'srv01','dc01' -ServerSecurityChecks`. Använd `-ServerSecurityChecks:$false` för att åsidosätta en aktiverad XML-inställning vid en enskild körning. När gruppen är avstängd samlas resultaten inte in och visas inte. Aktivering kan öka körningstiden.

| Kontroll | Omfattning och begränsningar |
|---|---|
| Brandvägg | Effektivt tillstånd och loggning av blockerade paket för Domain-, Private- och Public-profiler. Avstängd profil eller loggning ger varning; jämför med godkänd policy. |
| Microsoft Defender | I normalt läge kontrolleras realtidsskydd och signaturernas ålder (varning över sju dagar). Passivt läge ger `Partial`; saknad Defender-cmdlet ger `NotConfigured`. Antivirus från andra leverantörer kontrolleras inte; dessa statusar bevisar inte att skydd saknas. |
| SMBv1 | Kontrollerar om SMBv1 för **servern** är aktiverat, inte SMB-klienten. |
| RDP och NLA | Kontrollerar om RDP är avstängt eller kräver Network Level Authentication. Exponering, åtkomstregler och användare kontrolleras inte. |
| LAPS | Policy i Windows och äldre LAPS-registerplatser på medlemsservrar. Hittad policy ger `Partial`, inte bevis på lyckad lösenordsrotation eller säkerhetskopiering. Saknad policy ger `NotConfigured`; kontrollera effektiv policy och annan lösenordshantering separat. Domänkontrollanter ger `NotConfigured`. |

Detta är begränsade observationer, inte en fullständig säkerhetsgranskning. Undersök `Error`, `Partial` och `NotConfigured` och bedöm resultat mot serverns roll och godkänd baslinje.

### XML-exempel och krypterad logotyp

Exempel på tidsfönster och maxantal för privilegierade inloggningar:

```xml
<LogonDays>1</LogonDays>
<PrivilegedLogonMaxEvents>5000</PrivilegedLogonMaxEvents>
```

För en krypterad logotyp, kör på samma Windows-dator och med samma Windows-konto som ska generera instrumentpanelen:

```powershell
.\Set-EnvironmentHealthLogo.ps1 -ConfigPath C:\Reports\EnvironmentHealth.xml -LogoPath C:\Images\logo.png
```

PNG-filen krypteras med Windows DPAPI `CurrentUser` och lagras som `Dashboard/EncryptedLogo`. Den kan normalt inte dekrypteras av ett annat konto eller på en annan dator. För en schemalagd gMSA-uppgift måste den krypteras i samma gMSA-kontext på samma värd. Spara originalet säkert och kryptera på nytt vid flytt. Den genererade HTML-filen innehåller **okrypterad** logotyp och rapportdata. Om ingen krypterad logotyp finns används en valfri `logo.png` bredvid instrumentspanelskriptet. Finns ingen av dem visas ingen logotyp. Dekrypteringsfel stoppar genereringen.

### Körningstid och parametrar

Kontroller körs parallellt per kontroll och mål i en runspace-pool. Konsolen visar en förloppsindikator och en rad per färdig uppgift med status och tidsåtgång; samma information skrivs till loggen. Resultaten returneras i uppgiftsordning och identiska upprepade resultat returneras en gång. Diskkontroller med `CapacityHistoryPath` körs som en uppgift för att skydda den gemensamma historikfilen.

Långsamma kontroller kan bero på otillgängliga CRL-/OCSP-adresser, Windows Update-sökningar eller blockerade portar. `CertificateRevocationMode` kan ställas till `Offline` eller `NoCheck`, men då kan återkallade certifikat missas. Högre `ThrottleLimit` kan öka belastningen.

| Parameter | Standard | Beskrivning |
|---|---|---|
| `ConfigPath` | Ingen | Valfri XML-konfiguration; uttryckliga parametrar åsidosätter XML. |
| `Servers` | Ingen | Servrar för certifikat, diskar, starttid, lokala administratörer, uppdateringar, tjänster och loggar. |
| `ServerSecurityChecks` | Av | Aktiverar valfria kontroller av brandvägg, Defender, SMBv1, RDP/NLA och LAPS-policy för `Servers`. |
| `DomainControllers` | Alla identifierade i aktuell domän | Domänkontrollanter för kataloghälsa; `LogServers` anges separat. |
| `LogServers` | Ingen | Datorer vars lokala säkerhetsloggar läses. |
| `EventCollectors` | Ingen | Windows Event Collector-värdar vars Wecsvc och prenumerationer inventeras. |
| `AdditionalPrivilegedGroups` | Ingen | Ytterligare domängrupper för medlemskaps- och privilegiekontroller. |
| `CertificateAuthorities` | Ingen | CA-värdar vars CertSvc-tjänst kontrolleras. |
| `ExpectedCertificateTemplates` | Ingen | Mallar som förväntas vara publicerade av minst en enterprise CA. |
| `GmsaTests` | Ingen | Hashtabell som kopplar värdar till installerade gMSA-konton som ska testas. |
| `SccmProvider`, `SiteCode` | Ingen | SMS Provider och webbplatskod med tre tecken; ange båda eller ingen. |
| `NewServerDays` | 30 | Antal dagar bakåt för nya serverobjekt i AD. |
| `CertificateDays` | 60 | Varnar för certifikat som går ut inom antalet dagar, inklusive redan utgångna. |
| `LogonDays` | 1 | Antal dagar bakåt för säkerhetshändelser. |
| `PrivilegedLogonMaxEvents` | 5000 | Maximalt antal händelser per fråga och loggserver; nådd gräns ger `Partial`. |
| `BackupMaxAgeDays` | 2 | Antal dagar bakåt för Configuration Manager-statusmeddelanden. |
| `ReplicationMaxAgeHours` | 24 | Högsta ålder för metadata om lyckad AD-replikering. |
| `TimeOffsetMinutes` | 5 | Största tillåtna absoluta tidsskillnad mellan DC och insamlare. |
| `DiskFreePercent` | 20 | Varning när ledigt utrymme på en fast logisk disk är lägre än procentgränsen. |
| `InstalledUpdateMaxAgeDays` | 45 | Varning när senaste daterade installerade uppdatering är äldre än antal dagar. Odaterade uppdateringar ger `Partial`; `Win32_QuickFixEngineering` visar inte alla komponentuppdateringar. |
| `CriticalServices` | EventLog, LanmanServer, W32Time, Winmgmt, WinRM | Automatiska tjänster som förväntas köras på varje mål i `Servers`. |
| `EventLogMaxPercent` | 90 | Varning när Application-, System- eller Security-loggen når denna andel av maxstorleken. |
| `CapacityHistoryPath` | Ingen | Valfri lokal JSON-fil för diskhistorik; skydda den som övriga rapportdata. |
| `CapacityTrendDays` | 7 | Minsta ålder på jämförelsepunkt för disktrend. |
| `CapacityTrendDropPercent` | 10 | Varning vid minst denna minskning i procentenheter av ledigt diskutrymme. |
| `StaleDays` | 90 | Aktiverade användare/datorer utan inloggning så länge rapporteras som inaktuella. |
| `KrbtgtMaxAgeDays` | 180 | Varning när krbtgt-lösenordet är äldre än detta antal dagar. |
| `MinPasswordLength` | 12 | Minsta godtagbara lösenordslängd i domänens standardprincip. |
| `LogPath` | `.\Logs` bredvid skriptet | Katalog för körningsloggar. En tom sträng stänger av loggning. |
| `LogRetentionDays` | 30 | Äldre loggfiler raderas vid start. |
| `ThrottleLimit` | 8 | Maximalt antal parallella kontrolluppgifter; `1` kör en åt gången. |
| `CertificateRevocationMode` | `Online` | Återkallelsekontroll: `Online`, `Offline` (endast cache) eller `NoCheck`. |

### Omfattning och tolkning

- Standardgrupperna omfattar Domain Admins och inbyggda Backup Operators i aktuell domän samt Enterprise Admins i skogsroten. Ytterligare grupper löses i aktuell domän. Bedöm alltid medlemskap och privilegier mot en godkänd rollmodell; inventeringen avgör inte om medlemskap är otillåtet.
- Katalogkontroller omfattar replikeringsmetadata, LDAP, DNS A/SRV, SYSVOL/NETLOGON, DFS Replication-händelser och tidsskillnad mot insamlaren. De bevisar inte SYSVOL-konsistens, DFS-R-backlogg eller att domänens tidshierarki är korrekt.
- gMSA-inventeringen visar AD-konfiguration, inte att kontot fungerar. Värdtestet gäller endast angivna konton och värdar.
- Utgångsdatum kontrolleras i `Cert:\LocalMachine\My`. Kedje- och återkallelsekontroller omfattar LocalMachine-lager men inte användarlager. CA-kontrollerna validerar inte utfärdandeprinciper, CA-databas eller CA-certifikatens livscykel.
- Configuration Manager-kontrollen söker efter lyckat statusmeddelande 5035 och senare varningar/fel inom tidsfönstret. Ett lyckat jobb bevisar inte att en återställning fungerar. Andra säkerhetskopieringsprodukter och SQL-only-backuper kontrolleras inte.
- Privilegierade inloggningar omfattar händelse 4624 för aktuellt upplösta gruppmedlemmar och 4672 med undantag för SYSTEM, LOCAL SERVICE, NETWORK SERVICE och medlemmar i Domain Controllers (högst 20 undantagna SID). Filtrering sker på loggservern. Om frågan når `PrivilegedLogonMaxEvents` utelämnas äldre träffar och resultatet blir `Partial`. Historiska medlemskap, andra privilegierade grupper, värdar som inte angetts och utgångna loggar täcks inte.
- Diskkontrollen gäller fasta logiska diskar, inte omonterade volymer eller nätverksresurser. Uppdateringar jämförs inte med en godkänd patchbaslinje. Event Collector-inventeringen bevisar inte att alla källor levererar händelser. En stoppad Wecsvc ger `NotConfigured`; undersök detta om värden ska samla händelser. Disktrender kräver upprepade körningar med samma skyddade historikfil.

Ytterligare kontroller att överväga är SYSVOL-konsistens och backlogg, delegerade AD-behörigheter mot rollmodellen, detaljerade lösenordsprinciper, externa/immutabla säkerhetskopior, återställningstester och verifiering av händelsevidarebefordran hela vägen.

### Konfigurera kontroller med `NotConfigured`

`NotConfigured` betyder att en nödvändig parameter eller produktintegration saknas, inte att kontrollen har klarat eller misslyckats. Konfigurera relevanta kontroller, kör rapporten igen och generera instrumentpanelen på nytt.

| Kontroll | Konfiguration |
|---|---|
| Server, disk, omstart, certifikat, uppdatering, tjänst och lokala administratörer | Ange aktuella servrar med `-Servers`. |
| Privilegierade säkerhetshändelser | Ange relevanta DC:er och servrar med `-LogServers`, aktivera granskning och behåll händelser minst `-LogonDays`. |
| gMSA-värdtest | Ange exempelvis `-GmsaTests @{ 'srv01.corp.example.com' = @('svcApp') }`. |
| Windows Event Collector | Ange faktiska insamlare med `-EventCollectors`; Wecsvc måste köras för att prenumerationer ska läsas. |
| Configuration Manager-version och säkerhetskopiering | Ange både `-SccmProvider` och `-SiteCode`; kontot behöver läsbehörighet till `root/SMS/site_<SiteCode>`. |
| CA-tjänst och mallar | Ange `-CertificateAuthorities` och `-ExpectedCertificateTemplates` enligt godkänd baslinje. |
| Ytterligare privilegierade grupper | Ange godkända grupper med `-AdditionalPrivilegedGroups`. |
| Disktrender | Ange `-CapacityHistoryPath` och kör upprepade gånger med samma skyddade fil. |
| Externa/immutabla kopior och återställningstester | Ingen leverantörsoberoende integration finns. Samla bevis från godkänd backupplattform och verifiera återställning och integritet, inte bara jobbstatus. |

Ett testcertifikat eller nytt gMSA krävs inte för rapporten. Om sådana behövs för ett godkänt labb finns [exempel och säkerhetsanvisningar på engelska](README.md#optional-test-certificate-and-gmsa-setup).

## HTML-instrumentpanel

`New-EnvironmentHealthDashboard.ps1` skapar en fristående HTML-fil som fungerar offline. Behåll katalogen `templates` bredvid skriptet. Översikten visar en ruta per kontroll med den allvarligaste statusen och antal statusar. Klicka på en ruta för resultat per mål och sedan på en rad för detaljer. Övriga tabeller behåller resultaten per mål.

```powershell
.\Get-EnvironmentHealth.ps1 -Servers 'srv01' | .\New-EnvironmentHealthDashboard.ps1 -OutputPath C:\Reports\health.html
.\New-EnvironmentHealthDashboard.ps1 -InputPath C:\Reports\environment-health.json -OutputPath C:\Reports\health.html
```

Parametrarna är `InputObject` (pipeline), `InputPath` (JSON från `ConvertTo-Json -Depth 10`), `OutputPath` (standard `.\EnvironmentHealthDashboard.html`) och `Title`. Skydda HTML-filen eftersom den kan innehålla känsliga uppgifter. En valfri `logo.png` bredvid skriptet visas uppe till vänster och bäddas in i HTML-filen om ingen krypterad XML-logotyp används.

Datum visas i UTC. Äldre rapporter med `/Date(...)/` eller ISO 8601 formateras också. Generera om rapporten och HTML-filen efter en uppdatering; gamla exporter ändras inte automatiskt. `LastLogonDate` bygger på replikerad `lastLogonTimestamp` och är ungefärligt. För exakt senaste inloggning över domänkontrollanterna måste icke-replikerad `lastLogon` läsas från varje DC.

Använd en domänansluten administrationsdator för insamlingen, behåll skript, `checks` och `templates` tillsammans och skydda utdatamappen. Instrumentpanelen kan visas offline i en modern webbläsare; `/` söker och utskrift kan användas för PDF. Den [engelska installationsguiden](README.md#dashboard-setup) innehåller kompletta exempel för installation och schemaläggning, inklusive gMSA-behörigheter.
