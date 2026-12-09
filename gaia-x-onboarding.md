# GAIA-X onboarding (production)

How an RI-SCALE participant obtains a GAIA-X Compliance VC from a production clearing house. Do
the lab run in [`gaia-x-dev-test.md`](gaia-x-dev-test.md) first: it uses the same setup with a
free certificate. This guide is also the reference for the certificate rules, the credential
formats and the clearing-house operators.

Last checked against the live GAIA-X services: 2026-12-09. Parts of the official GAIA-X
documentation are out of date; where they disagree, this guide follows the deployed services.

---

## What GAIA-X means for RI-SCALE

GAIA-X is not a data centre or a storage provider. It is a European framework of rules for
trusted data spaces, and for RI-SCALE its practical output is one thing: a **Compliance VC**, a
credential issued by a GAIA-X Digital Clearing House (GXDCH) stating that the organisation is a
valid GAIA-X participant.

No connector is needed. Industrial data spaces (Catena-X, Manufacturing-X) negotiate contracts
through the Eclipse Dataspace Connector (EDC) and the DCP protocol, but none of the data spaces
RI-SCALE works with do:

| Data space | Authentication used |
|---|---|
| Copernicus CDSE | Keycloak, OAuth2 `client_credentials`, CloudFerro keys-manager |
| Destination Earth DEDL | EUMETSAT RODEO Keycloak, OAuth2 `client_credentials` |
| EOSC | EGI Check-in (OIDC) |
| EUCAIM | EGI Check-in (OIDC) |

So the goal is only to **hold a valid Compliance VC and publish it**, with the files behind it.

Membership of the GAIA-X Association (AISBL) is a separate, optional process that gives voting
rights and working-group access. It is not needed for a Compliance VC. Apply through
`aisbl-membership@gaia-x.eu` or <https://forms.membersplatform.gaia-x.eu/>.

---

## The steps

1. **Identity certificate:** buy an EV SSL certificate.
2. **`did:web`:** publish `did.json` and `cert.pem` on your domain.
3. **Credentials:** get the Legal Registration Number VC from a Notary; sign the Legal Person
   and Terms & Conditions VCs.
4. **Submit:** send them to a GXDCH Compliance Service, which returns the Compliance VC.
5. **Publish and renew:** host all six files, re-submit before the Compliance VC expires, and
   optionally announce it on the Credential Event Service (CES).

Steps 3 and 4 are done in the GAIA-X Wizard (Step 4, Option A), which you learned in the lab
run. You do steps 1, 2 and 5. Once this works, the `gx` tool
([`automation/README.md`](automation/README.md)) can be adapted to automate steps 2 to 5 and the
renewals.

---

## Step 1 — Identity certificate

**Buy an EV SSL certificate.** A production Registry accepts a certificate only if:

1. its chain ends in a GAIA-X trust anchor. That list is the EU Trusted List plus the browser
   root programmes, so any reputable public CA qualifies;
2. the leaf carries the CA/Browser Forum EV policy OID `2.23.140.1.1`. Otherwise the answer is
   `409 "The leaf certificate provided is not EV-SSL - 2.23.140.1.1 OID is missing"`.

An eIDAS QTSP can sell an EV SSL certificate (D-Trust, GlobalSign, Sectigo, Actalis, DigiCert all
do). A Qualified Certificate for Electronic Seal cannot be used: it is a document-signing
certificate without that OID. Expect 1–5 days of vetting and €100–300 per year. Ask the CA to
confirm the OID in writing.

**Decide where the private key lives before ordering.** Every credential and every renewal is
signed with it. The Wizard signs in the browser of the machine you use; the key doesn't leave
that browser. Keep the key (usually the `.p12` the CA delivers) on a secured admin machine, never
on the web host. For automation with `gx`, it is later imported into OpenBao, which signs without
ever exposing it ([`automation/README.md`](automation/README.md), *Choose your setup*).

**Each operator decides whether EV is required**, through the `evsslonly` flag of its Registry:

```bash
curl -s https://<operator-registry>/v2/configurations/credentials | grep -o 'evsslonly[^}]*'
```

As of 2026-12-09:

| Registry | `evsslonly` |
|---|---|
| deltaDAO, OVHcloud, Aerospace Digital Exchange, circularsolution, CISPE | `true` |
| T-Systems (`gx-registry.gxdch.dih.telekom.com/v2`) | `false` |
| Pfalzkom | did not answer |
| GAIA-X lab `/development` and `/main` | `false` |
| GAIA-X lab `/v2` | `true` |

T-Systems may therefore accept a certificate without EV. Confirm with the operator before
relying on that: the flag is a setting, not a published policy.

**`cert.pem`** must contain the full chain ending in the self-signed root; see
[`gaia-x-dev-test.md`](gaia-x-dev-test.md), Step 2.1. The identity certificate is not the web
server's TLS certificate: Let's Encrypt stays fine for HTTPS, in production too. That means two
certificates and two renewal cycles.

---

## Step 2 — `did:web`

GAIA-X identifies participants with `did:web`: `did:web:your.domain.eu` resolves to
`https://your.domain.eu/.well-known/did.json`. It needs a domain you control, with HTTPS on port
443. `did.json` holds the public key of the identity certificate, with `x5u` pointing at
`cert.pem`; [`static/.well-known/did.json.example`](static/.well-known/did.json.example) shows the
shape, and `scripts/generate_did_json.py` generates it (lab run, Step 2.2). nginx serves it with the
required `Content-Type: application/json` and `Access-Control-Allow-Origin: *`.

Check it the same way as in the lab ([`gaia-x-dev-test.md`](gaia-x-dev-test.md), Step 2.3), with
your operator's Registry: `https://<operator-registry>/v2/api/trustAnchor/chain/file`.

---

## Step 3 — Credentials

The Wizard produces these three credentials for you (Step 4, Option A). This section describes
what they contain, to check the result and to produce them without the Wizard.

Each credential has its own permanent URL as its `id`. All are **enveloped VC-JWTs**: the
credential is the payload of a JWS ([W3C VC-JOSE-COSE](https://www.w3.org/TR/vc-jose-cose/#with-jose)).
The ones you sign use `RS256` or `ES256`, matching the key in `did.json`, and must carry `iss`
(your DID) and `kid` (the verification method, e.g. `did:web:your.domain.eu#key-1`) in the
protected header.

### 3a. Legal Registration Number (LRN)

Issued and signed by the operator's Notary, which checks the number against the external
register:

```
GET https://<operator-notary>/v2/registration-numbers/{type}/{value}
    ?vcId=<URL where you will publish it>&subjectId=<the same URL>#cs
```

`{type}` is `lei-code` (preferred), `vat-id`, `eori`, `tax-id` or `country-company-number`. EUID
is not supported. Both query parameters are required.

### 3b. Legal Person

| Field (`credentialSubject`) | Value |
|---|---|
| `schema:name` | registered legal name |
| `gx:registrationNumber` | `{ "id": "<LRN URL>#cs" }`, the LRN's subject |
| `gx:headquartersAddress` | `{ "type": "gx:Address", "gx:countryCode": "NL" }` |
| `gx:legalAddress` | same structure |

An address takes the ISO 3166-1 country code, and optionally `vcard:street-address`,
`vcard:postal-code`, `vcard:locality` and a NUTS-2 `vcard:region`. Nothing else is accepted.

`@context`:

```json
["https://www.w3.org/ns/credentials/v2", "https://w3id.org/gaia-x/2.5.0#", {"schema": "https://schema.org/"}]
```

`2.5.0` is the released GAIA-X ontology. The `schema` entry is needed because that context does
not define the prefix; keep it after the GAIA-X URL (see Step 4).
[`static/gaia-x/legal-person.jwt.example`](static/gaia-x/legal-person.jwt.example) shows a
complete credential.

### 3c. Terms & Conditions

Your acceptance of the GAIA-X terms, as a hash of their text:

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2", "https://w3id.org/gaia-x/2.5.0#"],
  "type": ["VerifiableCredential", "gx:Issuer"],
  "id": "https://your.domain.eu/gaia-x/tandc.jwt",
  "issuer": "did:web:your.domain.eu",
  "credentialSubject": {
    "id": "https://your.domain.eu/gaia-x/tandc.jwt#cs",
    "gaiaxTermsAndConditions": "4bd7554097444c960292b4726c2efa1373485e8a5565d94d41195214c5e0ceb3"
  }
}
```

The accepted hashes are listed in `gx:IssuerShape` of `https://<registry>/shapes/2.5.0`. As of
2026-12-09 they are the value above and
`067dcac5efd18c1927deb1ffed3feab6d0ad044c0a9a263e6d5d8bdc43224515`. A new value means new terms,
which someone must read and accept; `gx` stops when its configured hash is no longer accepted.

---

## Step 4 — Submit to a GXDCH

### Choose an operator

Each operator runs its own Notary, Registry and Compliance Service; use all three from the same
operator. The live list, with every host:

```bash
curl -s https://registry.lab.gaia-x.eu/v2/api/trusted-issuers
```

Its `registration-notary`, `registry` and `compliance` lists hold one entry per operator. As of
2026-12-09 seven operators run `/v2`: deltaDAO, OVHcloud, Aerospace Digital Exchange, Pfalzkom,
circularsolution, T-Systems and CISPE. The result is equivalent across operators; choose by
region, contract and the `evsslonly` flag (Step 1).

### Option A — the GAIA-X Wizard

The normal way, and the one practised in the lab run. The Wizard at <https://wizard.gaia-x.eu/>
does steps 3 and 4: it gets the LRN from the Notary, signs the Legal Person and T&C with your
key in the browser, and submits them. Use it on the admin machine that holds the key.

1. Open the menu (☰) and switch on **Advanced Mode** in the sidebar. Without it, two settings
   below are hidden.
2. **Participant compliance** → **Fill in manually** → **Start**, leaving *I'll use my own
   private key for signing (production use)* switched on.
3. **Legal Person:** legal data, and:
   - **Unique identifier of the LRN Verifiable Credential:** replace the default, which is a URL
     on the Wizard's server where the Wizard would publish the LRN, with your own
     `https://your.domain.eu/gaia-x/lrn.jwt`.
   - **Clearing House:** the operator whose Notary checks the number. *Any* picks one at random.
4. **Terms & Conditions:** tick the box.
5. **Signing key:** a private key (pasted or generated) or a hardware token through Fortify
   (eID signing is announced but not available yet); then your DID, its verification method,
   and the ids of the Legal Person, T&C and Compliance VCs. Type your own URLs; the *New*
   buttons create Wizard-hosted ones.
6. **Review & sign**, then **Compliance Check:** choose the same Clearing House and submit.
7. On the result page, **Download all credentials**.

`credentials.zip` holds the four credentials, named after their type. Copy them into `static/`:

| File in the zip | Place it at |
|---|---|
| `LegalPerson.jwt` | `static/gaia-x/legal-person.jwt` |
| `Issuer.jwt` (the Terms & Conditions) | `static/gaia-x/tandc.jwt` |
| `LegalRegistrationNumber.jwt` | `static/gaia-x/lrn.jwt` |
| `Compliance Verifiable Credential.jwt` | `static/gaia-x/compliance-vc.jwt` |

Or let `gx import-zip` place them by the URL inside each file; it needs only the configuration,
no key ([`automation/README.md`](automation/README.md), *Importing Wizard credentials*). The zip
doesn't contain the presentation the Wizard submitted, and you don't need it (see Option B).

### Option B — by hand

The three credentials go to the Compliance Service inside a **Verifiable Presentation (VP)**: an
envelope listing them, signed with your key, sent as a VP-JWT (`Content-Type:
application/vp+jwt`). The VP is only the submission; it isn't published or kept afterwards.

**Order: Legal Person, Terms & Conditions, then the LRN.** The Compliance Service checks every
credential against the ontology version of the *first* GAIA-X context it finds in the VP. The
Notary issues the LRN with the `development#` context, so if the LRN came first, the `2.5.0`
Legal Person and T&C would not be recognised (`400 "Please provide at least one Legal
Person"`).

```bash
VCID=$(python -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" \
       "https://your.domain.eu/gaia-x/compliance-vc.jwt")
curl -X POST \
  "https://<operator-compliance>/v2/api/credential-offers/standard-compliance?vcid=$VCID" \
  -H 'Content-Type: application/vp+jwt' \
  --data-binary @your-vp.jwt \
  -o static/gaia-x/compliance-vc.jwt \
  -w '\nHTTP %{http_code}  %{content_type}\n'
```

| Answer | Body |
|---|---|
| `201`, `application/vc+jwt` | the Compliance VC, one JWT string: keep the file |
| `4xx` | JSON naming the failed check: delete the file and fix the cause |

The service resolves your DID, verifies every signature against `cert.pem`, checks the chain
(and EV) with its Registry, checks the T&C hash and the shapes, and re-checks the registration
number with its Notary.

### Option C — automated, with `gx`

`gx` does Option B unattended, signing through OpenBao so the key never sits on the web host,
and repeats it before every expiry. See [`automation/README.md`](automation/README.md).

---

## Step 5 — Publish and renew

### What to host

| File | URL path | Role |
|---|---|---|
| DID document | `/.well-known/did.json` | the identity; resolved first by any verifier |
| Certificate chain | `/cert.pem` | the trust anchor for every signature |
| LRN VC | `/gaia-x/lrn.jwt` | the registration number, signed by the Notary |
| Legal Person VC | `/gaia-x/legal-person.jwt` | who you are |
| Terms & Conditions VC | `/gaia-x/tandc.jwt` | your acceptance of the terms |
| Compliance VC | `/gaia-x/compliance-vc.jwt` | the proof of participation |

The Compliance VC lists the other three credentials by URL and checksum, so verifiers fetch them
from here and compare. Requirements, all met by `nginx/nginx.conf`:

- HTTPS on port 443.
- `Content-Type: application/json` for `did.json`, `application/jwt` for the credentials.
- `Access-Control-Allow-Origin: *`, because resolvers and the Wizard fetch from browsers.
- **The URLs never change.** They are signed into the credentials; moving a file invalidates it.

### Renewal

| What | When | Consequence |
|---|---|---|
| Compliance VC | expires after about 90 days | submit again |
| Identity certificate | at most 200 days for certificates issued from 15 March 2026, 100 days from 15 March 2027 | new key → new `did.json` → **re-sign every credential** |
| CES announcement, if used | with every new Compliance VC | CES keeps events for at most one year |

By hand, renewing the Compliance VC means repeating Steps 3 and 4 (with the Wizard, about every
90 days) and placing the new files. Automating this is what the `gx` tool is for (Step 4,
Option C).

### Optional: announce on the Credential Event Service (CES)

CES is a public notice board, not a catalogue: it announces that a credential exists, so that
catalogues watching the feed come and fetch it. It accepts only credentials signed by a trusted
GXDCH.

The request is a CloudEvent with **lower-case** field names (the service's OpenAPI schema shows
camelCase, but the service reads lower case):

| Field | Value |
|---|---|
| `specversion` | `"1.0"` |
| `type` | `eu.gaia-x.credential` for a Compliance VC |
| `source` | a URI identifying you, e.g. your domain |
| `time` | UTC timestamp (RFC 3339) |
| `datacontenttype` | `application/json` |
| `data_base64` | the content of `compliance-vc.jwt` **as it is**, not base64-encoded again |
| `id` | optional UUID |

```bash
python - > ce.json <<'PY'
import json, datetime, uuid, pathlib
jwt = pathlib.Path("static/gaia-x/compliance-vc.jwt").read_text().strip()
print(json.dumps({
    "specversion": "1.0",
    "id": str(uuid.uuid4()),
    "type": "eu.gaia-x.credential",
    "source": "https://your.domain.eu/",
    "time": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
    "datacontenttype": "application/json",
    "data_base64": jwt,
}))
PY

curl -X POST "https://<operator-ces>/v2/credentials-events" \
     -H 'Content-Type: application/cloudevents+json' \
     --data-binary @ce.json -w '\nHTTP %{http_code}\n'
```

| Answer | Meaning |
|---|---|
| `201` | accepted |
| `400` | malformed event |
| `409` | signature invalid or issuer not trusted |
| `500` | server error |

The operator list doesn't include CES hosts, so **ask your operator for its CES URL**. Announce
every new Compliance VC, with the same `source` each time. To read the feed:
`curl -s "https://<operator-ces>/v2/credentials-events?size=20&page=0"`.

---

## Compliance levels

Standard compliance is enough to take part in GAIA-X data spaces. The label levels are optional:

| Level | Requires | Needed for RI-SCALE? |
|---|---|---|
| **Standard compliance** | a Compliance VC | yes |
| **Label Level 1** | GDPR-related declarations | no, unless a data space requires it |
| **Label Level 2** | ISO 27001 or equivalent | no |
| **Label Level 3** | EU-based provider, SOC 2 or BSI C5 | no |

---

## Checklist

```
[ ] Lab run completed (gaia-x-dev-test.md)
[ ] Operator chosen; its evsslonly flag checked
[ ] EV SSL certificate ordered; the CA confirmed OID 2.23.140.1.1
[ ] Private key kept on a secured admin machine, never on the web host or in git
[ ] Permanent domain with HTTPS on port 443
[ ] cert.pem = full chain ending in the self-signed root
[ ] did.json published; the DID resolves; the Registry answers {"result":true}
[ ] Credentials obtained with the Wizard; all four placed in static/gaia-x/
[ ] All six URLs answer 200 with the right Content-Type and CORS
[ ] Renewal planned: a new Compliance VC every ~90 days
[ ] (Optional) Compliance VC announced on CES
```

---

## Links

**Live services**

| Resource | URL |
|---|---|
| All GXDCH deployments and paths | https://catalogue.lab.gaia-x.eu/ |
| Production operators, with every host | https://registry.lab.gaia-x.eu/v2/api/trusted-issuers |
| A Registry's settings (incl. `evsslonly`) | `https://<operator-registry>/v2/configurations/credentials` |
| GAIA-X Wizard and its technical reference | https://wizard.gaia-x.eu/ · https://wizard.gaia-x.eu/aiDocumentation |
| GAIA-X ontology | https://docs.gaia-x.eu/ontology/development/ |

**Source code**

| Component | URL |
|---|---|
| Registry | https://gitlab.com/gaia-x/lab/compliance/gx-registry |
| Compliance Service | https://gitlab.com/gaia-x/lab/compliance/gx-compliance |
| Notary | https://gitlab.com/gaia-x/lab/compliance/gaia-x-notary-registrationnumber |
| Wizard | https://gitlab.com/gaia-x/lab/wizards/compliance-wizard |
| Credential Event Service | https://gitlab.com/gaia-x/lab/credentials-events-service |

**Policy and background**

| Resource | URL |
|---|---|
| GAIA-X membership | https://gaia-x.eu/join-gaia-x/ |
| Compliance Document | https://docs.gaia-x.eu/policy-rules-committee/compliance-document/latest/ |
| Trust Anchors | https://docs.gaia-x.eu/policy-rules-committee/compliance-document/24.11/Gaia-X_Trust_Anchors/ |
| Trust Framework | https://gaia-x.gitlab.io/policy-rules-committee/trust-framework/ |
| EU Trusted List (eIDAS QTSPs) | https://eidas.ec.europa.eu/efda/tl-browser/ |
| W3C VC-JOSE-COSE | https://www.w3.org/TR/vc-jose-cose/#with-jose |
| Demystifying GAIA-X Credentials (SCS) | https://scs.community/2024/10/15/demystifying-gaia-x-credentials/ |
