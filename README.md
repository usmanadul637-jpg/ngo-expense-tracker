
A blockchain-based transparency system for tracking and verifying non-profit organization expenditures with cryptographic proof of disbursement.

## Overview

This smart contract provides a decentralized ledger for NGO financial operations, enabling real-time tracking of fund allocations, expense reporting, and disbursement verification. The system ensures accountability through immutable records and multi-stakeholder authorization mechanisms.

## Core Features

### Fund Management
- Register organizational wallets with administrator privileges
- Track incoming donations with donor attribution
- Allocate budgets across multiple program categories
- Monitor available balances per category

### Expense Recording
- Submit detailed expense reports with metadata
- Attach supporting documentation hashes
- Categorize expenditures by program area
- Timestamp all transactions automatically

### Disbursement Verification
- Generate cryptographic proof for each payment
- Record vendor/recipient information
- Track approval status through workflow states
- Maintain complete audit trail

### Access Control
- Multi-tier permission system (admin, treasurer, auditor)
- Role-based function access
- Organization registration and validation
- Authorized personnel management

## Data Structures

The contract maintains several key data maps:
- **Organizations**: NGO profiles with verification status
- **Expense Records**: Complete transaction history
- **Budget Allocations**: Category-wise fund distribution
- **Disbursement Proofs**: Payment verification records
- **User Roles**: Permission assignments

## Usage Scenarios

1. **NGO Registration**: Organizations register with identifying information
2. **Budget Planning**: Administrators allocate funds to program categories
3. **Expense Submission**: Staff submit expense requests with documentation
4. **Approval Workflow**: Treasurers review and approve disbursements
5. **Verification**: Auditors access complete transaction history
6. **Public Transparency**: Donors verify fund utilization

## Security Features

- Immutable expense records
- Authorization checks on sensitive operations
- Cryptographic verification of disbursements
- Protected administrative functions
- Audit log preservation

## Technical Specifications

- Language: Clarity
- Platform: Stacks blockchain
- Testing: Clarinet framework
- Data persistence: On-chain storage

## Getting Started

```bash
# Check contract syntax
clarinet check

# Run test suite
clarinet test

# Open console for interaction
clarinet console
```

## Contract Functions

### Administrative
- `register-organization`: Initialize NGO profile
- `add-authorized-user`: Grant permissions
- `set-budget-allocation`: Define category budgets

### Operational
- `record-expense`: Log new expenditure
- `approve-disbursement`: Authorize payment
- `verify-disbursement`: Generate proof

### Query
- `get-organization-info`: Retrieve NGO details
- `get-expense-details`: Access transaction records
- `get-budget-status`: Check allocation balances
- `get-disbursement-proof`: Fetch verification data

## Compliance

This system supports:
- Financial transparency standards
- Donor reporting requirements
- Regulatory audit compliance
- Anti-fraud mechanisms

## License

MIT
