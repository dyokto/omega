// The runtime half of the example: workloads of the payments namespace
// may write ledger entries. The admission policies decide which pods and
// Certificates can hold a spiffe://omega.local/k8s/payments/... identity;
// this decides what that identity may do, on every request.
@id("payments-may-write-ledger")
permit (
  principal in Domain::"k8s.payments",
  action == Action::"write",
  resource == Ledger::"main"
);
