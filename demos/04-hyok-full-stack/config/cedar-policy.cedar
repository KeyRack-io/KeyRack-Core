// ═══════════════════════════════════════════════════════════════════════
// KeyRack HYOK Demo — Cedar Authorization Policies
// ═══════════════════════════════════════════════════════════════════════
//
// Policy evaluation model:
//   - Cedar default = DENY (no matching permit → request is forbidden)
//   - Principal UIDs come from the JWT `sub` claim
//   - Resource UIDs are the key LID assigned by KeyRack
//
// In this demo, two named principals are permitted: tenant-a-admin and
// tenant-b-admin, each on any action and any resource. Any other principal
// (the demo uses tenant-b-intruder) receives an implicit deny because it
// has no permit at all. That shows default-deny, not tenant isolation:
// no rule here compares a principal's tenant with a key's tenant.
//
// Production note: a real deployment would use attribute-based policies
// with entity attributes (tenant_id on principal, owner on resource) for
// fine-grained multi-tenant isolation. The current Cedar PDP evaluates
// entity UIDs; attribute-based entity stores are a roadmap item.
// ═══════════════════════════════════════════════════════════════════════

// Tenant A's admin can perform any action on any resource
permit(
  principal == KeyRack::Principal::"tenant-a-admin",
  action,
  resource
);

// Tenant B's admin can perform any action on any resource, including
// tenant A's keys: this policy does not separate tenants.
permit(
  principal == KeyRack::Principal::"tenant-b-admin",
  action,
  resource
);

// For the cross-tenant denial demo, we use a separate principal
// "tenant-b-intruder" which has NO matching permit rule.
// When this principal attempts to access tenant-a's keys, Cedar
// returns DENY by default.
