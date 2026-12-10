# cordova-plugin-plus-device-cert

Cordova-plugin (Android) voor de PLUS Zebra-app in OutSystems O11.
De plugin ondertekent een challenge (nonce) van de server met de private key van een
clientcertificaat dat QPR via Omnissa Workspace ONE op het toestel installeert.
De server controleert de handtekening en het certificaat met de extensie `DeviceCertificationVerify`.

Alleen toestellen met het door de MDM uitgerolde certificaat kunnen zo inloggen.

## Werking

```
App (Zebra)                                O11 server
-----------                                ----------
1. Login-scherm               ──────────►  GetDeviceChallenge  → ChallengeId + Nonce (Base64)
2. signChallenge(alias, nonce)             (plugin: SHA256withRSA over "DEVICECERT-CHALLENGE-V1:" + nonce-bytes)
3. Login(..., ChallengeId,    ──────────►  Challenge geldig + ongebruikt → markeer gebruikt
         Signature, Certificate)           DeviceCertVerify.VerifyChallengeSignature → pas dan User_Login
```

## API

Alle functies hangen onder `cordova.plugins.PlusDeviceCert`. Fouten komen altijd terug als `{ code, message }`.

### `signChallenge(options, success, error)`

| Optie | Type | Omschrijving |
|---|---|---|
| `alias` | string | Alias van het certificaat in de Android KeyChain, bv. `plus-zebra-device-auth` |
| `nonce` | string | Nonce van de server, **Base64** (aanbevolen: 32 willekeurige bytes) |
| `autoRequestAccess` | boolean | Standaard `true`: vraagt eenmalig toegang als de app die nog niet heeft |

Resultaat:

| Veld | Omschrijving |
|---|---|
| `signature` | Handtekening, Base64 |
| `certificate` | Clientcertificaat, Base64 (DER) |
| `algorithm` | `SHA256withRSA` (of `SHA256withECDSA` bij een EC-sleutel) |
| `alias` | Gebruikte alias |

**Belangrijk voor de server:** sinds versie 1.1.0 is de handtekening gezet over
`ASCII("DEVICECERT-CHALLENGE-V1:")` gevolgd door de **ruwe bytes** van de gedecodeerde nonce
(niet de Base64-tekst). Dit is `ContextPrefix` in de extensie `DeviceCertVerify`; beide moeten exact gelijk zijn.
Door die vaste prefix kan de sleutel alleen challenges ondertekenen en geen willekeurige andere data. In .NET:

```csharp
byte[] prefix = Encoding.ASCII.GetBytes("DEVICECERT-CHALLENGE-V1:");
byte[] nonce  = Convert.FromBase64String(nonceBase64);
byte[] message = prefix.Concat(nonce).ToArray();
rsa.VerifyData(message, Convert.FromBase64String(signature),
               HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
```

Versie 1.0.0 ondertekende de nonce zonder prefix en werkt niet met `DeviceCertVerify`.

### `requestAccess(options, success, error)`

Vraagt toegang tot het certificaat via `KeyChain.choosePrivateKeyAlias`.
Op een door Workspace ONE beheerd toestel kan de MDM dit **stil** beantwoorden. Zonder MDM-regel
ziet de gebruiker eenmalig een dialoog. Resultaat: `{ alias }`.

### `getStatus(options, success, error)`

Controleert zonder dialoog of de app toegang heeft. Handig voor diagnose.
Resultaat: `{ alias, accessible, subject?, issuer?, notAfter? }` (`notAfter` in ms sinds epoch).

### Foutcodes

| Code | Betekenis |
|---|---|
| `NOT_SUPPORTED` | Geen Android (bv. preview in de browser) |
| `INVALID_INPUT` | Alias ontbreekt, of nonce is leeg, te groot of geen geldige Base64 |
| `KEY_NOT_ACCESSIBLE` | Certificaat bestaat niet op het toestel, of de app heeft (nog) geen toegang |
| `ACCESS_DENIED` | Toegang geweigerd of geen certificaat gekozen in de dialoog |
| `WRONG_ALIAS` | In de dialoog is een ander certificaat gekozen dan verwacht |
| `CERT_NOT_FOUND` | Wel een key, maar geen certificaat bij de alias |
| `UNSUPPORTED_KEY` | Sleuteltype is geen RSA of EC |
| `KEYCHAIN_ERROR` | Fout van de Android KeyChain |
| `SIGN_FAILED` | Ondertekenen mislukt |
| `PLUGIN_ERROR` | Onverwachte fout zonder code |

## Gebruik in OutSystems O11

### 1. Wrapper-module

Maak een module (bv. `PlusDeviceCert_Plugin`) met in de **Extensibility Configurations**:

```json
{
  "plugin": {
    "url": "https://github.com/karelvandenberghe/plus-device-cert-plugin.git#1.2.0"
  }
}
```

Gebruik altijd een **tag** (`#1.2.0`), zodat een nieuwe commit niet ongemerkt in een build terechtkomt.
Blijft de repo privé, lever de plugin dan als zip-resource aan in plaats van via de URL
(zie de OutSystems-documentatie voor jullie MABS-versie). Zet nooit een GitHub-token in de URL.

### 2. Client action `SignChallenge`

Inputs: `Alias` (Text), `Nonce` (Text).
Outputs: `Signature`, `Certificate`, `Algorithm`, `ErrorCode`, `ErrorMessage` (Text).

JavaScript-node:

```javascript
var p = (window.cordova && cordova.plugins) ? cordova.plugins.PlusDeviceCert : null;
if (!p) {
    $parameters.ErrorCode = 'PLUGIN_NOT_AVAILABLE';
    $parameters.ErrorMessage = 'De PlusDeviceCert-plugin is niet geladen.';
    $resolve();
    return;
}
p.signChallenge({ alias: $parameters.Alias, nonce: $parameters.Nonce },
    function (r) {
        $parameters.Signature = r.signature;
        $parameters.Certificate = r.certificate;
        $parameters.Algorithm = r.algorithm;
        $resolve();
    },
    function (e) {
        $parameters.ErrorCode = e.code;
        $parameters.ErrorMessage = e.message;
        $resolve();
    });
```

Voeg op dezelfde manier eventueel `GetStatus` toe voor een diagnosescherm.

### 3. Server-kant (in de app)

- `GetDeviceChallenge`: maakt 32 willekeurige bytes (cryptografisch veilig), slaat ze Base64 op in
  `DeviceChallenge` (Id, Nonce, CreatedOn, IsUsed) en geeft `ChallengeId` + `Nonce` terug.
- `Login` uitgebreid met `ChallengeId`, `Signature`, `Certificate`:
  1. Challenge bestaat, `IsUsed = False`, niet ouder dan 60 seconden → direct `IsUsed = True`
  2. `DeviceCertificationVerify` met het certificaat, de CA uit een Site Property, de nonce en de handtekening
  3. Alleen bij succes `User_Login`
  4. Elke poging loggen (gebruiker, DeviceUUID, resultaat, reden)
- Site Property `DeviceCheck_Enabled` om eerst alleen te loggen en later te blokkeren.
- Timer die oude challenges opruimt.

## Testen zonder Workspace ONE

1. Zet `plus-zebra-device.p12` op een test-Zebra.
2. *Instellingen → Beveiliging → Versleuteling en referenties → Certificaat installeren → VPN- en app-gebruikerscertificaat*.
3. Geef als naam exact de alias: `plus-zebra-device-auth`.
4. Start de app en log in: Android toont eenmalig een dialoog om het certificaat te kiezen. Daarna niet meer. Werkt ook op Android 8.x/9 (vanaf 1.2.0), waar de KeyChain bij ontbrekende toegang een fout gooit in plaats van null terug te geven.

Via Workspace ONE moet die dialoog **niet** verschijnen. Verschijnt hij toch, dan heeft QPR de
stille certificaattoegang voor deze app nog niet ingesteld.

## Wat QPR moet regelen

- Certificaatprofiel met `plus-zebra-device.p12`, alias `plus-zebra-device-auth`
- Stille toegang tot het certificaat voor alleen de package van deze app
- Certificaat verwijderen bij unenroll of enterprise wipe

## Versies

Bump bij elke wijziging de versie in `plugin.xml` en `package.json`, maak een git-tag en pas de tag in de
Extensibility Configuration aan.
