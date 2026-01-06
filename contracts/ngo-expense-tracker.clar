;; NGO Expense Tracker Smart Contract
;; Tracks organizational expenses with cryptographic proof of disbursement

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-authorized (err u101))
(define-constant err-org-not-found (err u102))
(define-constant err-already-registered (err u103))
(define-constant err-invalid-amount (err u104))
(define-constant err-insufficient-budget (err u105))
(define-constant err-expense-not-found (err u106))
(define-constant err-already-approved (err u107))
(define-constant err-not-pending (err u108))
(define-constant err-invalid-category (err u109))
(define-constant err-invalid-status (err u110))

;; Role constants
(define-constant role-admin u1)
(define-constant role-treasurer u2)
(define-constant role-auditor u3)
(define-constant role-staff u4)

;; Status constants
(define-constant status-pending u1)
(define-constant status-approved u2)
(define-constant status-rejected u3)
(define-constant status-disbursed u4)

;; Data Variables
(define-data-var organization-counter uint u0)
(define-data-var expense-counter uint u0)
(define-data-var disbursement-counter uint u0)

;; Data Maps

;; Organization registry
(define-map organizations
  { org-id: uint }
  {
    name: (string-ascii 100),
    admin: principal,
    registration-number: (string-ascii 50),
    active: bool,
    total-budget: uint,
    total-spent: uint,
    created-at: uint
  }
)

;; Organization lookup by principal
(define-map org-by-admin
  { admin: principal }
  { org-id: uint }
)

;; User roles within organizations
(define-map user-roles
  { org-id: uint, user: principal }
  { role: uint, active: bool }
)

;; Budget allocations by category
(define-map budget-allocations
  { org-id: uint, category: (string-ascii 50) }
  {
    allocated-amount: uint,
    spent-amount: uint,
    remaining-amount: uint
  }
)

;; Expense records
(define-map expenses
  { expense-id: uint }
  {
    org-id: uint,
    submitter: principal,
    amount: uint,
    category: (string-ascii 50),
    description: (string-ascii 200),
    vendor: (string-ascii 100),
    documentation-hash: (string-ascii 64),
    status: uint,
    submitted-at: uint,
    approved-by: (optional principal),
    approved-at: (optional uint)
  }
)

;; Disbursement proofs
(define-map disbursement-proofs
  { disbursement-id: uint }
  {
    expense-id: uint,
    org-id: uint,
    recipient: principal,
    amount: uint,
    payment-hash: (string-ascii 64),
    verification-code: (string-ascii 32),
    disbursed-by: principal,
    disbursed-at: uint,
    notes: (string-ascii 200)
  }
)

;; Expense to disbursement mapping
(define-map expense-disbursements
  { expense-id: uint }
  { disbursement-id: uint }
)

;; Donation tracking
(define-map donations
  { org-id: uint, donation-id: uint }
  {
    donor: principal,
    amount: uint,
    purpose: (string-ascii 100),
    received-at: uint
  }
)

(define-map org-donation-counter
  { org-id: uint }
  { counter: uint }
)

;; Read-only functions

(define-read-only (get-organization-info (org-id uint))
  (map-get? organizations { org-id: org-id })
)

(define-read-only (get-org-by-admin (admin principal))
  (map-get? org-by-admin { admin: admin })
)

(define-read-only (get-user-role (org-id uint) (user principal))
  (map-get? user-roles { org-id: org-id, user: user })
)

(define-read-only (get-budget-allocation (org-id uint) (category (string-ascii 50)))
  (map-get? budget-allocations { org-id: org-id, category: category })
)

(define-read-only (get-expense-details (expense-id uint))
  (map-get? expenses { expense-id: expense-id })
)

(define-read-only (get-disbursement-proof (disbursement-id uint))
  (map-get? disbursement-proofs { disbursement-id: disbursement-id })
)

(define-read-only (get-expense-disbursement (expense-id uint))
  (map-get? expense-disbursements { expense-id: expense-id })
)

(define-read-only (get-current-expense-count)
  (var-get expense-counter)
)

(define-read-only (get-current-org-count)
  (var-get organization-counter)
)

(define-read-only (get-current-disbursement-count)
  (var-get disbursement-counter)
)

;; Authorization helpers

(define-private (is-contract-owner)
  (is-eq tx-sender contract-owner)
)

(define-private (has-role (org-id uint) (user principal) (required-role uint))
  (match (map-get? user-roles { org-id: org-id, user: user })
    role-data (and (is-eq (get role role-data) required-role) (get active role-data))
    false
  )
)

(define-private (is-org-admin (org-id uint) (user principal))
  (match (map-get? organizations { org-id: org-id })
    org-data (is-eq (get admin org-data) user)
    false
  )
)

(define-private (is-authorized (org-id uint) (user principal) (min-role uint))
  (or
    (is-org-admin org-id user)
    (has-role org-id user min-role)
  )
)

;; Public functions

(define-public (register-organization 
    (name (string-ascii 100)) 
    (registration-number (string-ascii 50))
    (initial-budget uint))
  (let
    (
      (new-org-id (+ (var-get organization-counter) u1))
    )
    (asserts! (is-none (map-get? org-by-admin { admin: tx-sender })) err-already-registered)
    (asserts! (> initial-budget u0) err-invalid-amount)
    
    (map-set organizations
      { org-id: new-org-id }
      {
        name: name,
        admin: tx-sender,
        registration-number: registration-number,
        active: true,
        total-budget: initial-budget,
        total-spent: u0,
        created-at: burn-block-height
      }
    )
    
    (map-set org-by-admin
      { admin: tx-sender }
      { org-id: new-org-id }
    )
    
    (map-set user-roles
      { org-id: new-org-id, user: tx-sender }
      { role: role-admin, active: true }
    )
    
    (var-set organization-counter new-org-id)
    (ok new-org-id)
  )
)

(define-public (add-authorized-user (org-id uint) (user principal) (role uint))
  (begin
    (asserts! (is-org-admin org-id tx-sender) err-not-authorized)
    (asserts! (is-some (map-get? organizations { org-id: org-id })) err-org-not-found)
    
    (map-set user-roles
      { org-id: org-id, user: user }
      { role: role, active: true }
    )
    (ok true)
  )
)

(define-public (revoke-user-access (org-id uint) (user principal))
  (begin
    (asserts! (is-org-admin org-id tx-sender) err-not-authorized)
    
    (match (map-get? user-roles { org-id: org-id, user: user })
      role-data
        (begin
          (map-set user-roles
            { org-id: org-id, user: user }
            { role: (get role role-data), active: false }
          )
          (ok true)
        )
      err-not-authorized
    )
  )
)

(define-public (set-budget-allocation 
    (org-id uint) 
    (category (string-ascii 50)) 
    (amount uint))
  (begin
    (asserts! (is-org-admin org-id tx-sender) err-not-authorized)
    (asserts! (is-some (map-get? organizations { org-id: org-id })) err-org-not-found)
    (asserts! (> amount u0) err-invalid-amount)
    
    (map-set budget-allocations
      { org-id: org-id, category: category }
      {
        allocated-amount: amount,
        spent-amount: u0,
        remaining-amount: amount
      }
    )
    (ok true)
  )
)

(define-public (record-donation 
    (org-id uint) 
    (amount uint) 
    (purpose (string-ascii 100)))
  (let
    (
      (donation-count (default-to u0 (get counter (map-get? org-donation-counter { org-id: org-id }))))
      (new-donation-id (+ donation-count u1))
    )
    (asserts! (is-some (map-get? organizations { org-id: org-id })) err-org-not-found)
    (asserts! (> amount u0) err-invalid-amount)
    
    (map-set donations
      { org-id: org-id, donation-id: new-donation-id }
      {
        donor: tx-sender,
        amount: amount,
        purpose: purpose,
        received-at: burn-block-height
      }
    )
    
    (map-set org-donation-counter
      { org-id: org-id }
      { counter: new-donation-id }
    )
    
    (match (map-get? organizations { org-id: org-id })
      org-data
        (begin
          (map-set organizations
            { org-id: org-id }
            (merge org-data { total-budget: (+ (get total-budget org-data) amount) })
          )
          (ok new-donation-id)
        )
      err-org-not-found
    )
  )
)

(define-public (record-expense
    (org-id uint)
    (amount uint)
    (category (string-ascii 50))
    (description (string-ascii 200))
    (vendor (string-ascii 100))
    (documentation-hash (string-ascii 64)))
  (let
    (
      (new-expense-id (+ (var-get expense-counter) u1))
    )
    (asserts! (is-authorized org-id tx-sender role-staff) err-not-authorized)
    (asserts! (is-some (map-get? organizations { org-id: org-id })) err-org-not-found)
    (asserts! (> amount u0) err-invalid-amount)
    
    (match (map-get? budget-allocations { org-id: org-id, category: category })
      budget-data
        (begin
          (asserts! (>= (get remaining-amount budget-data) amount) err-insufficient-budget)
          
          (map-set expenses
            { expense-id: new-expense-id }
            {
              org-id: org-id,
              submitter: tx-sender,
              amount: amount,
              category: category,
              description: description,
              vendor: vendor,
              documentation-hash: documentation-hash,
              status: status-pending,
              submitted-at: burn-block-height,
              approved-by: none,
              approved-at: none
            }
          )
          
          (var-set expense-counter new-expense-id)
          (ok new-expense-id)
        )
      err-invalid-category
    )
  )
)

(define-public (approve-expense (expense-id uint))
  (match (map-get? expenses { expense-id: expense-id })
    expense-data
      (begin
        (asserts! (is-authorized (get org-id expense-data) tx-sender role-treasurer) err-not-authorized)
        (asserts! (is-eq (get status expense-data) status-pending) err-not-pending)
        
        (map-set expenses
          { expense-id: expense-id }
          (merge expense-data {
            status: status-approved,
            approved-by: (some tx-sender),
            approved-at: (some burn-block-height)
          })
        )
        (ok true)
      )
    err-expense-not-found
  )
)

(define-public (reject-expense (expense-id uint))
  (match (map-get? expenses { expense-id: expense-id })
    expense-data
      (begin
        (asserts! (is-authorized (get org-id expense-data) tx-sender role-treasurer) err-not-authorized)
        (asserts! (is-eq (get status expense-data) status-pending) err-not-pending)
        
        (map-set expenses
          { expense-id: expense-id }
          (merge expense-data {
            status: status-rejected,
            approved-by: (some tx-sender),
            approved-at: (some burn-block-height)
          })
        )
        (ok true)
      )
    err-expense-not-found
  )
)

(define-public (disburse-funds
    (expense-id uint)
    (recipient principal)
    (payment-hash (string-ascii 64))
    (verification-code (string-ascii 32))
    (notes (string-ascii 200)))
  (match (map-get? expenses { expense-id: expense-id })
    expense-data
      (let
        (
          (new-disbursement-id (+ (var-get disbursement-counter) u1))
          (org-id (get org-id expense-data))
          (amount (get amount expense-data))
          (category (get category expense-data))
        )
        (asserts! (is-authorized org-id tx-sender role-treasurer) err-not-authorized)
        (asserts! (is-eq (get status expense-data) status-approved) err-invalid-status)
        
        (map-set disbursement-proofs
          { disbursement-id: new-disbursement-id }
          {
            expense-id: expense-id,
            org-id: org-id,
            recipient: recipient,
            amount: amount,
            payment-hash: payment-hash,
            verification-code: verification-code,
            disbursed-by: tx-sender,
            disbursed-at: burn-block-height,
            notes: notes
          }
        )
        
        (map-set expense-disbursements
          { expense-id: expense-id }
          { disbursement-id: new-disbursement-id }
        )
        
        (map-set expenses
          { expense-id: expense-id }
          (merge expense-data { status: status-disbursed })
        )
        
        (match (map-get? budget-allocations { org-id: org-id, category: category })
          budget-data
            (map-set budget-allocations
              { org-id: org-id, category: category }
              {
                allocated-amount: (get allocated-amount budget-data),
                spent-amount: (+ (get spent-amount budget-data) amount),
                remaining-amount: (- (get remaining-amount budget-data) amount)
              }
            )
          false
        )
        
        (match (map-get? organizations { org-id: org-id })
          org-data
            (map-set organizations
              { org-id: org-id }
              (merge org-data { total-spent: (+ (get total-spent org-data) amount) })
            )
          false
        )
        
        (var-set disbursement-counter new-disbursement-id)
        (ok new-disbursement-id)
      )
    err-expense-not-found
  )
)

(define-public (update-organization-budget (org-id uint) (new-budget uint))
  (begin
    (asserts! (is-org-admin org-id tx-sender) err-not-authorized)
    (asserts! (> new-budget u0) err-invalid-amount)
    
    (match (map-get? organizations { org-id: org-id })
      org-data
        (begin
          (map-set organizations
            { org-id: org-id }
            (merge org-data { total-budget: new-budget })
          )
          (ok true)
        )
      err-org-not-found
    )
  )
)

(define-public (deactivate-organization (org-id uint))
  (begin
    (asserts! (is-org-admin org-id tx-sender) err-not-authorized)
    
    (match (map-get? organizations { org-id: org-id })
      org-data
        (begin
          (map-set organizations
            { org-id: org-id }
            (merge org-data { active: false })
          )
          (ok true)
        )
      err-org-not-found
    )
  )
)

(define-public (reactivate-organization (org-id uint))
  (begin
    (asserts! (is-org-admin org-id tx-sender) err-not-authorized)
    
    (match (map-get? organizations { org-id: org-id })
      org-data
        (begin
          (map-set organizations
            { org-id: org-id }
            (merge org-data { active: true })
          )
          (ok true)
        )
      err-org-not-found
    )
  )
)

;; title: ngo-expense-tracker
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

