# GAIA-X lab run

Before going to production, use the free GAIA-X lab to:

1. **learn the GAIA-X Wizard**, the tool used for the production credentials, and check that
   our legal data passes;
2. **prepare and check the hosting**: certificate chain, `did.json`, serving;
3. optionally, **obtain a lab Compliance VC for our own identity**, by hand.

Production then follows in [`gaia-x-onboarding.md`](gaia-x-onboarding.md).

Last checked against the live GAIA-X lab services: 2026-12-09.

---

## What carries over to production

Everything built here is reused unchanged; only the files in `static/` are replaced.

| | Stays the same | Replaced for production |
|---|---|---|
| Compose project, nginx, scripts | ✅ | |
| Domain and URL layout | ✅ | |
| Identity certificate and its key | | an EV SSL certificate ([`gaia-x-onboarding.md`](gaia-x-onboarding.md), Step 1) |
| `did.json` | | regenerated from the new certificate |
| The four credentials | | issued by a production GXDCH |

So use the domain you intend to keep: the DID and every credential URL derive from it.

---

## Lab endpoints

| Service | Endpoint |
|---|---|
| Notary (registration numbers) | `https://registrationnumber.notary.lab.gaia-x.eu/development` |
| Registry (trust anchors, shapes) | `https://registry.lab.gaia-x.eu/development` |
| Compliance | `https://compliance.lab.gaia-x.eu/development` |
| Credential Event Service (CES) | `https://ces-development.lab.gaia-x.eu` — don't push test credentials: it is public |
| Wizard | `https://wizard.gaia-x.eu` |

Use the `/development` path. The lab's `/v2` path behaves like production and refuses any
certificate that isn't EV SSL. All lab paths are listed at <https://catalogue.lab.gaia-x.eu/>.

---

## Step 0 — Legal data

| Required | Example |
|---|---|
| Registered legal name, exactly as in the official register | `Stichting EGI` |
| One registration number and its type | VAT ID `NL821984986B01` |
| Country of the headquarters (ISO 3166-1) | `NL` |
| Country of the legal address (ISO 3166-1) | `NL` |

The registration number is checked against the real external register (VIES for a VAT ID)
even in the lab, so it must be genuine. The Wizard accepts LEI, VAT ID and EORI; EUID is not
supported.

Addresses take only the country code, plus optionally street, postal code, locality and a
NUTS-2 region (`NL32`). Subdivision codes such as `NL-NH` are refused.

---

## Step 1 — The Wizard in test mode

The Wizard is used for the production credentials too, so this is the time to learn it. Its
own key works only against production clearing houses; against the lab, it runs in **test
mode**, signing with its own test identity. That checks our **legal data**: the registration
number passes a GAIA-X Notary and the data passes the Compliance Service's validation.

1. Open <https://wizard.gaia-x.eu/> → **Participant compliance** → **Fill in manually**.
2. **Start:** switch **off** *I'll use my own private key for signing (production use)*. It is
   on by default. The page then warns that the result is for testing only.
3. **Legal Person:** enter the Step 0 data. **Next** sends the number to the lab Notary; a wrong
   number fails here.
4. **Terms & Conditions:** tick *I agree to the terms and conditions*.
5. **Review & sign:** **Sign**.
6. **Compliance Check:** **Submit to a GXDCH for compliance checking**.

Success is a page with a *Compliance credential* tagged "Test". Each credential has a **View**
button that shows its content: a good way to see what the production credentials will contain.

**What to do with the result:** nothing. *Download all credentials* gives a `credentials.zip`,
but its credentials belong to the Wizard's test identity (`did:web:vc-jwt.io`), not to us: don't
host them and don't push them to CES.

**What leaves your browser:** the registration number goes to the lab Notary, and the legal name
and countries go to the external `vc-jwt.io` service, which signs for the test identity. Nothing
is stored on the Wizard's server.

---

## Step 2 — Prepare and check the hosting

The same steps are needed in production; doing them now finds problems early.

### 2.1 Certificate and `cert.pem`

Get a Let's Encrypt certificate for the domain, or use the organisation's own:

```bash
certbot certonly --standalone -d gaia-x.our-domain.eu
```

`cert.pem` must hold the **full chain, leaf first, ending in a self-signed root**. This is the
most common cause of failure:

| `cert.pem` contains | Registry answers |
|---|---|
| leaf and intermediates only (certbot's `fullchain.pem`, `openssl pkcs12 -chain`) | `409` *Root certificate is not self-signed* |
| the self-signed root, but a cross-signed intermediate left out | `409` *… invalid signature* |
| **leaf, all intermediates, self-signed root** | **`200 {"result":true}`** |

```bash
cp /etc/letsencrypt/live/gaia-x.our-domain.eu/fullchain.pem static/cert.pem
curl -s https://letsencrypt.org/certs/isrgrootx1.pem >> static/cert.pem   # the self-signed root

# from a CA's PKCS#12 instead:
#   openssl pkcs12 -in our-cert.p12 -nokeys -chain -out static/cert.pem
#   cat root-ca.pem >> static/cert.pem
```

The certificate's key signs the credentials. Keep it out of the repository and off the web
host.

### 2.2 `did.json`, serving and credential URLs

```bash
python scripts/generate_did_json.py --domain gaia-x.our-domain.eu --cert static/cert.pem \
    > static/.well-known/did.json
docker compose up -d
```

The script also checks the chain from 2.1 (add `--strict` to fail on problems).

Every credential carries its own URL as its `id`, fixed before it is issued and never changed
afterwards. Use the standard paths:

| Credential | URL |
|---|---|
| Legal Registration Number | `https://gaia-x.our-domain.eu/gaia-x/lrn.jwt` |
| Legal Person | `https://gaia-x.our-domain.eu/gaia-x/legal-person.jwt` |
| Terms & Conditions | `https://gaia-x.our-domain.eu/gaia-x/tandc.jwt` |
| Compliance VC | `https://gaia-x.our-domain.eu/gaia-x/compliance-vc.jwt` |

### 2.3 Check

```bash
# the DID resolves; it must show our key, type JsonWebKey2020, with x5u pointing at cert.pem
curl "https://dev.uniresolver.io/1.0/identifiers/did:web:gaia-x.our-domain.eu"

# the Registry accepts the chain: expect exactly {"result":true}
curl -X POST "https://registry.lab.gaia-x.eu/development/api/trustAnchor/chain/file" \
     -H 'Content-Type: application/json' \
     -d '{"uri":"https://gaia-x.our-domain.eu/cert.pem"}'
```

A `409` means the chain is wrong (2.1). A clearing house would refuse the credentials for the
same reason.

---

## Step 3 — Optional: a lab Compliance VC for our own identity

Step 1 used the Wizard's test identity, and the Wizard can't use our key against the lab. To see
our own certificate, DID and hosting accepted end to end before production, the credentials can
be obtained by hand. This is also what the `gx` tool automates
([`automation/README.md`](automation/README.md)), so it is a useful preparation for automating
later.

### 3.1 Get the Legal Registration Number VC

```bash
LRN=https://gaia-x.our-domain.eu/gaia-x/lrn.jwt
curl -G "https://registrationnumber.notary.lab.gaia-x.eu/development/registration-numbers/vat-id/NL821984986B01" \
     --data-urlencode "vcId=$LRN" --data-urlencode "subjectId=$LRN#cs" \
     -o static/gaia-x/lrn.jwt
```

The Notary checks the number and returns the credential, signed by the Notary, with our URL as
its `id`. The file must contain a single JWT (`eyJ…`); if the Notary refuses, it contains the
error as JSON instead, so delete it and fix the cause.

### 3.2 Sign the Legal Person and Terms & Conditions VCs

Write both credentials and sign them with the identity key. Their content and the signing format
are in [`gaia-x-onboarding.md`](gaia-x-onboarding.md), Step 3. Save them as
`static/gaia-x/legal-person.jwt` and `static/gaia-x/tandc.jwt`.

### 3.3 Submit them for the Compliance VC

Put the three credentials into a Verifiable Presentation (VP), sign it, and send it to the
Compliance Service; how, and in which order, is in [`gaia-x-onboarding.md`](gaia-x-onboarding.md),
Step 4, Option B. For the lab, use the endpoint
`https://compliance.lab.gaia-x.eu/development/api/credential-offers/standard-compliance`. A `201`
answer is the Compliance VC: save it as `static/gaia-x/compliance-vc.jwt`. Any other answer is
JSON naming the check that failed.

### 3.4 Check that all six files are online

```bash
for f in .well-known/did.json cert.pem gaia-x/lrn.jwt gaia-x/legal-person.jwt gaia-x/tandc.jwt gaia-x/compliance-vc.jwt; do
  curl -s -o /dev/null -w "%{http_code}  $f\n" "https://gaia-x.our-domain.eu/$f"
done
```

All must answer `200`. The Compliance VC lists the other three credentials by URL and checksum,
so anyone verifying our compliance later fetches them from here and compares. The hosted files
must stay exactly the ones that were submitted.

---

## Checklist

```
[ ] Step 0  Legal data collected; the registration number is LEI, VAT ID or EORI (not EUID)
[ ] Step 1  The Wizard in test mode ends with a "Test" Compliance credential
[ ] Step 2  cert.pem = full chain ending in the self-signed root
            did.json generated and served; credential URLs fixed
            the DID resolves; the Registry answers {"result":true}
[ ] Step 3  (optional) LRN, Legal Person, T&C and Compliance VCs published;
            all six URLs answer 200; nothing pushed to CES
```
