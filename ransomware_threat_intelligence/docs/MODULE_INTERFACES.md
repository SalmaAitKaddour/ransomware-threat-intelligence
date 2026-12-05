# Module Interfaces --- Ransomware Threat Intelligence Blockchain

**Status:** Proposed interface contract --- review and approve together
before implementation.\
**Project:** Blockchain-Based Decentralized Threat Intelligence Sharing
for Early Identification of Unknown Ransomware Variants.

This document defines how the Python modules communicate. Both team
members should use the same names, parameters, and return types. If an
interface changes, update this document and coordinate the change before
merging code.

## 1. General conventions

-   Python 3.10+.
-   Use type hints for public classes and methods.
-   Timestamps are UTC ISO 8601 strings, for example
    `2026-12-05T14:30:00Z`.
-   IDs are strings.
-   Hashes are lowercase hexadecimal SHA-256 strings (64 characters).
-   Digital signatures and serialized public keys are Base64-encoded
    strings, except where PEM encoding is explicitly used below.
-   Transaction and block hashing/signing use deterministic canonical
    JSON: UTF-8, sorted keys, and compact separators.
-   `to_dict()` returns JSON-serializable data. It must not include a
    private key.
-   Detailed threat reports remain off-chain. The transaction stores a
    SHA-256 hash of the report.
-   `None` means that an optional value is absent.
-   Do not store real malware samples, secrets, private keys, or
    sensitive raw logs in the Git repository.

## 2. Shared data types

### 2.1 Indicator

``` python
from typing import TypedDict

class Indicator(TypedDict):
    type: str          # e.g. "behavior", "file_hash", "ip", "domain"
    value: str
    description: str
```

### 2.2 Transaction

A transaction represents one threat-intelligence action.

  --------------------------------------------------------------------------------
  Field                 Type                             Required Description
  --------------------- ------------------- --------------------- ----------------
  `transaction_id`      `str`                                 Yes Unique
                                                                  transaction
                                                                  identifier

  `organization_id`     `str`                                 Yes ID of the
                                                                  issuing
                                                                  organization

  `action`              `str`                                 Yes `PUBLISH`,
                                                                  `CONFIRM`,
                                                                  `ENRICH`, or
                                                                  `REVOKE`

  `threat_id`           `str`                                 Yes Identifier
                                                                  shared by
                                                                  related reports

  `threat_type`         `str`                                 Yes Normally
                                                                  `RANSOMWARE` for
                                                                  this project

  `indicators`          `list[Indicator]`                     Yes Indicators being
                                                                  shared

  `report_hash`         `str`                                 Yes SHA-256 hash of
                                                                  the off-chain
                                                                  report

  `confidence`          `float`                               Yes Confidence score
                                                                  between `0.0`
                                                                  and `1.0`

  `timestamp`           `str`                                 Yes UTC ISO 8601
                                                                  timestamp

  `previous_version`    `str \| None`                          No Earlier related
                                                                  transaction ID,
                                                                  if applicable

  `digital_signature`   `str \| None`                          No Base64 signature
                                                                  over the
                                                                  canonical
                                                                  payload,
                                                                  excluding this
                                                                  field
  --------------------------------------------------------------------------------

**Proposed public interface --- `intelligence/transaction.py`:**

``` python
class Transaction:
    def __init__(
        self,
        transaction_id: str,
        organization_id: str,
        action: str,
        threat_id: str,
        threat_type: str,
        indicators: list[Indicator],
        report_hash: str,
        confidence: float,
        timestamp: str,
        previous_version: str | None = None,
        digital_signature: str | None = None,
    ) -> None: ...

    def to_dict(self, include_signature: bool = True) -> dict: ...

    def signing_payload(self) -> dict: ...

    @classmethod
    def from_dict(cls, data: dict) -> "Transaction": ...
```

`signing_payload()` returns the transaction fields excluding
`digital_signature`. `to_dict()` returns all fields by default.

### 2.3 Organization

An organization is a permissioned network participant.

  -----------------------------------------------------------------------
  Field                   Type                    Description
  ----------------------- ----------------------- -----------------------
  `organization_id`       `str`                   Unique organization ID

  `organization_name`     `str`                   Display name

  `public_key`            `str`                   Serialized public key

  `role`                  `str`                   `THREAT_DISCOVERER`,
                                                  `THREAT_VALIDATOR`, or
                                                  `THREAT_CONSUMER`

  `status`                `str`                   For example `ACTIVE` or
                                                  `REVOKED`
  -----------------------------------------------------------------------

**Proposed public interface --- `security/identity.py`:**

``` python
class Organization:
    def __init__(
        self,
        organization_id: str,
        organization_name: str,
        public_key: str,
        role: str,
        status: str = "ACTIVE",
    ) -> None: ...

    def to_dict(self) -> dict: ...

def create_organization(
    organization_id: str,
    organization_name: str,
    role: str,
) -> Organization: ...

def verify_identity(
    organization: Organization,
    trusted_organizations: dict[str, Organization],
) -> bool: ...
```

Private keys are generated and stored locally by the security module.
They are never fields of `Organization`, transactions, or blocks.

### 2.4 Block

A block groups transactions accepted by the network.

  ------------------------------------------------------------------------
  Field                    Type                    Description
  ------------------------ ----------------------- -----------------------
  `index`                  `int`                   Position in the chain

  `timestamp`              `str`                   UTC ISO 8601 timestamp

  `transactions`           `list[dict]`            Serialized transactions

  `previous_hash`          `str`                   Hash of the preceding
                                                   block

  `merkle_root`            `str`                   Merkle root of the
                                                   block transactions

  `validator_signatures`   `list[dict]`            Signatures from
                                                   organizations
                                                   validating this block

  `block_hash`             `str`                   SHA-256 hash of
                                                   canonical block
                                                   payload, excluding this
                                                   field
  ------------------------------------------------------------------------

**Proposed public interface --- `blockchain/block.py`:**

``` python
class Block:
    def __init__(
        self,
        index: int,
        timestamp: str,
        transactions: list[dict],
        previous_hash: str,
        merkle_root: str,
        validator_signatures: list[dict] | None = None,
        block_hash: str | None = None,
    ) -> None: ...

    def to_dict(self, include_hash: bool = True) -> dict: ...

    def hash_payload(self) -> dict: ...

    def compute_hash(self) -> str: ...
```

A validator signature entry has this shape:

``` python
{
    "organization_id": "ORG_B",
    "signature": "<base64-signature>"
}
```

The exact block payload signed by validators must be fixed before
implementation. A practical rule is to sign the candidate block's
canonical payload excluding both `block_hash` and
`validator_signatures`, then attach the signatures and calculate the
final block hash over the complete block payload excluding `block_hash`.

## 3. Module interfaces

### 3.1 `security/hashing.py`

``` python
def canonical_json(data: dict) -> bytes: ...

def calculate_hash(data: bytes | str) -> str: ...

def calculate_merkle_root(transactions: list[dict]) -> str: ...
```

Responsibilities: - Produce deterministic JSON bytes. - Calculate
SHA-256. - Calculate a Merkle root from canonical serialized
transactions. - Define empty-list behavior consistently (recommended:
SHA-256 of empty bytes).

### 3.2 `security/signatures.py`

Use Ed25519 signatures through the Python `cryptography` package.

``` python
def generate_keys() -> tuple[str, str]:
    # Return (private_key_pem, public_key_pem).

def sign_data(data: bytes, private_key_pem: str) -> str:
    # Return a Base64-encoded Ed25519 signature.

def verify_signature(
    data: bytes,
    signature_b64: str,
    public_key_pem: str,
) -> bool: ...
```

Private-key files must be excluded from Git using `.gitignore`. For the
demonstration, use generated test keys only.

### 3.3 `intelligence/threat_report.py`

``` python
class ThreatReport:
    def __init__(
        self,
        report_id: str,
        threat_id: str,
        organization_id: str,
        description: str,
        observed_behaviors: list[str],
        analysis_results: dict,
        created_at: str,
    ) -> None: ...

    def to_dict(self) -> dict: ...

def create_report(data: dict) -> ThreatReport: ...

def calculate_report_hash(report: ThreatReport) -> str: ...
```

The prototype may store reports as local JSON files. This is a simulated
off-chain store, not a production secure storage service.

### 3.4 `intelligence/validation.py`

``` python
def validate_transaction(
    transaction: Transaction,
    organizations: dict[str, Organization],
) -> tuple[bool, str]: ...
```

Checks basic business rules, required fields, allowed actions,
confidence range, organization status, and the transaction signature. A
valid signature proves origin/integrity, not that an indicator is
factually true.

### 3.5 `blockchain/blockchain.py`

``` python
class Blockchain:
    def __init__(self) -> None: ...

    def add_transaction(self, transaction: Transaction) -> None: ...

    def create_block(
        self,
        validator_signatures: list[dict],
    ) -> Block: ...

    def add_block(self, block: Block) -> bool: ...

    def validate_chain(self) -> bool: ...

    def get_threat_history(self, threat_id: str) -> list[dict]: ...
```

Responsibilities: - Keep the local chain and pending transactions. -
Create a candidate block from pending transactions. - Verify block
linkage and integrity before appending. - Preserve history; corrections
and revocations are new transactions, not deletions.

`add_block()` returns `True` only if the block passes the agreed checks
and is appended.

### 3.6 `blockchain/consensus.py`

For this educational prototype, the team proposes a permissioned
**2-of-3 validation quorum**. This is a simplified quorum demonstration,
not a full Byzantine Fault Tolerant consensus protocol such as PBFT.

``` python
def validate_block(
    block: Block,
    organizations: dict[str, Organization],
) -> tuple[bool, str]: ...

def reach_consensus(
    block: Block,
    validator_organizations: list[Organization],
    signatures: list[dict],
) -> bool: ...
```

Rules to agree before coding: - Only active, authorized validator
organizations count. - Each organization counts at most once for a given
block. - At least two distinct authorized validators out of the three
configured organizations must approve. - Signatures must verify against
the exact agreed canonical block payload. - Three simulated nodes on one
computer do not provide real infrastructure independence.

### 3.7 `network/node.py` and `network/communication.py`

``` python
class NetworkNode:
    def __init__(
        self,
        organization: Organization,
        blockchain: Blockchain,
    ) -> None: ...

    def receive_transaction(self, transaction_data: dict) -> tuple[bool, str]: ...

    def receive_block(self, block_data: dict) -> tuple[bool, str]: ...

def broadcast_transaction(transaction_data: dict, peer_urls: list[str]) -> dict: ...

def broadcast_block(block_data: dict, peer_urls: list[str]) -> dict: ...
```

For the first local prototype, peer communication can use Flask HTTP
endpoints on localhost with different ports. A node must validate
received data; it must not accept a block merely because it received it.

### 3.8 `application/routes.py` and `application/app.py`

Proposed Flask routes:

  Method   Route                    Purpose
  -------- ------------------------ ------------------------------------------
  `GET`    `/`                      Dashboard
  `GET`    `/chain`                 View local blockchain
  `GET`    `/threats`               List shared threat intelligence
  `POST`   `/transactions`          Submit a threat-intelligence transaction
  `POST`   `/blocks/receive`        Receive and validate a proposed block
  `GET`    `/threats/<threat_id>`   View the history of one threat

The route layer handles HTTP input/output and calls the
application/domain modules. It should not implement hashing, signatures,
or consensus itself.

## 4. Agreed data flow

1.  An organization creates a detailed `ThreatReport` off-chain.
2.  The report is serialized canonically and hashed with SHA-256.
3.  The organization creates a `Transaction` containing selected
    indicators and the report hash.
4.  The originating organization signs the transaction's
    `signing_payload()`.
5.  Nodes validate the transaction's structure, identity, signature, and
    business rules.
6.  A candidate `Block` is created and submitted for the agreed 2-of-3
    validation quorum.
7.  The accepted block is appended and shared with the other nodes.
8.  A correction or revocation is represented by a new transaction
    referencing the earlier version.

## 5. Team work split

  -----------------------------------------------------------------------
  Team member                         Main modules
  ----------------------------------- -----------------------------------
  Member A                            `blockchain/block.py`,
                                      `blockchain/blockchain.py`,
                                      `blockchain/consensus.py`,
                                      `security/hashing.py`,
                                      `security/signatures.py`,
                                      `security/identity.py`

  Member B                            `intelligence/transaction.py`,
                                      `intelligence/threat_report.py`,
                                      `intelligence/validation.py`,
                                      `application/app.py`,
                                      `application/routes.py`, HTML
                                      templates

  Both                                `network/`, integration tests,
                                      README, demo, interface changes
  -----------------------------------------------------------------------

Both members should review the shared data structures and function
signatures before implementing their assigned modules.

## 6. Decisions to confirm together before coding

-   [ ] Confirm the transaction and block fields in this document.
-   [ ] Confirm the exact canonical JSON rules and timestamp format.
-   [ ] Confirm the exact data signed by a transaction issuer.
-   [ ] Confirm the exact data signed by a block validator.
-   [ ] Confirm the 2-of-3 quorum and its limitations.
-   [ ] Confirm how off-chain JSON reports are stored and referenced.
-   [ ] Confirm the Flask route names and request/response JSON formats.
-   [ ] Add tests for serialization, hashes, signatures, invalid
    transactions, and chain validation.

**Important:** This is the proposed shared contract. Do not silently
change a public method name, parameter, field, or return type. Discuss
the change with the other team member and update this file in the same
pull request.
