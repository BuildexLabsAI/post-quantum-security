# Vendor questions

A repository shows which outside services a product uses. It does not show how those services
are configured or what they support. This file turns each kind of service into questions the
owner can send or look up.

Use only the sections for services the repository actually shows (an SDK in the dependencies, a
provider block in infrastructure-as-code, a hostname in configuration). Name the evidence. Do
not answer the questions yourself from memory: vendor support changes monthly. If you look an
answer up during the audit, cite the vendor page and the date. Otherwise leave it as a question.

Ask for specifics. "Do you support post-quantum cryptography?" gets a yes from every sales
team. "Which key-exchange groups does the endpoint we use negotiate today, and is
`X25519MLKEM768` among them?" gets an answer that can be checked.

## Any vendor

1. Which post-quantum algorithms and parameter sets do you support in production today, on the
   exact product and plan we use? Name them as the standards do (`ML-KEM-768`, `ML-DSA-65`,
   `X25519MLKEM768`).
2. Are they on by default, or must we enable them? Where is the setting?
3. Can we see, per connection or per operation, which algorithm was used (a log field, a
   response header, a metric)?
4. What is your published timeline for the parts that are not supported yet? Send the public
   link.
5. Which cryptographic module do you use, and what is its validation status for the new
   algorithms, if we need validated cryptography?
6. When you retire a classical algorithm, how much notice do customers get, and what breaks?

## CDN, load balancer and edge

1. Client to edge: is hybrid key exchange (`X25519MLKEM768`) offered on our zones today? On all
   plans? On custom certificates as well?
2. **Edge to origin:** does the edge offer a hybrid group when it connects to our origin, and
   what does our origin have to support for that? This hop is often classical even when the
   browser-facing hop is not.
3. Internal links between your data centres: are they covered?
4. Can we set the order of key-exchange groups, or only turn a feature on or off?
5. What share of our traffic negotiates a hybrid group today? Where do we read that number?
6. Does enabling it change handshake size limits, WAF rules or bot detection that inspect the
   first packet?

## Cloud platform and managed runtime

1. Which TLS policies on managed load balancers, API gateways and ingress offer hybrid key
   exchange, and what are their exact policy names?
2. Do the service endpoints we call (storage, queues, secrets, key management) accept hybrid key
   exchange from our SDK version? From which SDK release?
3. Do managed runtimes and base images we deploy on ship a TLS library that offers the hybrid
   groups? From which image or runtime version?
4. Service-to-service encryption that the platform does for us (mesh, VPC-level encryption,
   inter-region links): which key exchange does it use?
5. VPN and private connectivity products: which key-exchange options exist, and is a
   post-quantum or pre-shared-key option available?

## Key management service and HSM

1. Which key types can we create today: `ML-KEM`, `ML-DSA`, `SLH-DSA`, and at which parameter
   sets? In which regions?
2. Our existing asymmetric keys are RSA or ECC and are used for wrapping or signing. What is
   the supported way to move to a post-quantum key: a new key and a rewrap, or an in-place
   change?
3. For envelope encryption: is the wrapping of data keys under a symmetric key end to end, or is
   there an asymmetric step anywhere in import, export, replication or cross-account sharing?
4. Is there a rewrap operation that changes the wrapping key without exposing the data key to
   us? What are its rate limits? We need to size a job for our number of keys.
5. Key import and bring-your-own-key: which algorithm protects the key in transit to you?
6. HSMs: which firmware version adds the new algorithms, and can our devices take it?
7. Can a signing key be used for a hybrid or dual signature, or do we combine two keys
   ourselves?

## Managed database, cache and storage

1. Client connections: which TLS versions and key-exchange groups does the endpoint accept? Is a
   hybrid group offered, and from which engine or proxy version?
2. Replication, backups and cross-region copies: how is the transport encrypted?
3. Encryption at rest: is the key hierarchy symmetric all the way to a root key in a KMS or
   HSM? Is any public-key wrapping involved?
4. Exports and snapshots shared with another account or downloaded: how are they protected?
5. Do client drivers for our language need a minimum version to negotiate the new groups?

## Identity provider and authentication service

1. Which algorithms sign the tokens you issue to us today, and how are signing keys rotated? Is
   the key set published with key identifiers?
2. What is your plan for post-quantum token signatures, and how will relying parties be told?
   Will tokens become larger, and by how much?
3. Do your SDKs verify against the published key set by key identifier, with an allow-list of
   algorithms, or do they need a configured key?
4. Passkeys and WebAuthn: which credential algorithms do you accept, and can new ones be added
   without re-enrolling users?
5. SAML and other signed assertions: which signature algorithms, and what is the plan?
6. The connection to your service: does it offer hybrid key exchange?

## Certificate authority

1. What is your timeline for issuing certificates with post-quantum or hybrid signatures?
2. Will certificate lifetimes or chain sizes change, and what do clients need to support?
3. For a private CA product: can we create a post-quantum root or intermediate now, alongside
   the current one?

## Code signing, app stores and update channels

1. Which signature algorithms does the platform accept for our releases, and is there a
   post-quantum option or a dual-signature option?
2. Who holds the signing key: us or the platform? If the platform, what is its migration plan?
3. How do already-installed clients learn to trust a new signing key?
4. For device firmware: can the boot chain's verification key be changed in the field, and
   which algorithms does the hardware root of trust support?

## Payment, messaging and other API providers

1. Webhooks from you to us: are they signed with a shared secret (HMAC) or with a public key?
   If a public key, which algorithm, and what is the plan?
2. Requests from us to you: does your API endpoint offer hybrid key exchange?
3. Do you send us data encrypted to our public key (for example files or reports)? With which
   scheme?

## Recording the answers

In the report, give each vendor one row: the evidence that the service is in use (file and
line), the questions that apply, and a column for the answer, empty unless you looked it up and
can cite it. An unanswered question is a correct result of an audit. A guessed answer is not.
