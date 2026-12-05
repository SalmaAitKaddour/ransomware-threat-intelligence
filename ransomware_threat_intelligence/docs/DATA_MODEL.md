# Data Model — Ransomware Threat Intelligence Blockchain

## 1. Purpose

This document defines the common data structures used by the project. All team members must follow these structures to ensure compatibility between the blockchain, security, intelligence and application modules.

## 2. Main Data Structures

### Transaction
Represents a threat intelligence operation.

Attributes:
- `transaction_id`: string
- `organization_id`: string
- `action`: string (`PUBLISH`, `CONFIRM`, `ENRICH`, `REVOKE`)
- `threat_id`: string
- `threat_type`: string
- `indicators`: list
- `report_hash`: string
- `confidence`: float
- `timestamp`: string
- `previous_version`: string or null
- `digital_signature`: string

### Organization
Represents a participant in the permissioned network.

Attributes:
- `organization_id`: string
- `organization_name`: string
- `public_key`: string
- `role`: string
- `status`: string

### Block
Represents a validated collection of transactions.

Attributes:
- `index`: integer
- `timestamp`: string
- `transactions`: list
- `previous_hash`: string
- `merkle_root`: string
- `validator_signatures`: list
- `block_hash`: string

### ThreatReport
Contains detailed threat analysis stored off-chain.

Attributes:
- `report_id`: string
- `threat_id`: string
- `organization_id`: string
- `description`: string
- `observed_behaviors`: list
- `analysis_results`: dictionary
- `created_at`: string

## 3. Common Rules

1. All timestamps use ISO 8601 format in UTC.
2. Transactions must be digitally signed by their originating organization.
3. Private keys must never be shared or stored on the blockchain.
4. Detailed threat reports remain off-chain.
5. The report hash is calculated using SHA-256.
6. A correction or revocation creates a new transaction; previous records are not deleted.
7. All modules must use the same field names and data types.
8. Transaction and block data must use canonical JSON serialization before hashing or signing.

## 4. Team Agreement

Any modification to these structures must be discussed and approved by both team members before implementation.