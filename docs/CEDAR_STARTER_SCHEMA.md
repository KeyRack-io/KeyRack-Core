# Cedar Starter Schema for KeyRack

This document is a draft schema, not yet a ready-to-use one. Its entity
types and action names do not match what the bundled `keyrack-cedar-pdp`
evaluates today. The bundled engine names:

- the caller `KeyRack::Principal::"<principal id>"`;
- the target `KeyRack::Resource::"<resource id>"` (the key's LID for key
  operations);
- the operation `KeyRack::Action::"kms:<Operation>"`, for example
  `KeyRack::Action::"kms:Encrypt"`.

Do not load this schema into the bundled engine with `CEDAR_SCHEMA_PATH`.
Requests would not validate against it, and the engine refuses them. For
policies that run against the bundled engine, start from the tested examples
in [`docs/examples/`](examples/) and the example in the
[integration guide](INTEGRATION_GUIDE.md#example-cedar-policy).

For background on Cedar, see [cedarpolicy.com](https://www.cedarpolicy.com/).

---

## Schema

```cedarschema
namespace KeyRack {

    // ── Entity types ──────────────────────────────────────

    entity User in [Group] = {
        "email"?: String,
        "department"?: String,
    };

    entity Service in [Group] = {
        "service_name"?: String,
    };

    entity Group;

    entity Key = {
        "namespace": String,
        "key_spec": String,
        "key_usage": String,
        "state": String,
        "tags"?: Record,
    };

    entity Alias = {
        "target_key": Key,
    };

    entity HsmConnection = {
        "provider_type": String,
        "namespace": String,
    };

    entity Namespace = {
        "name": String,
    };

    // ── Actions ───────────────────────────────────────────

    // Key lifecycle
    action CreateKey appliesTo {
        principal: [User, Service],
        resource: [Namespace],
        context: ContextShape,
    };

    action DescribeKey appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action EnableKey appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action DisableKey appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action ScheduleKeyDeletion appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    // Additional permission required alongside ScheduleKeyDeletion when
    // allow_dependent_data_loss=true; this does not bypass in-flight journals.
    action ScheduleKeyDeletionWithDependentDataLoss appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action CancelKeyDeletion appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    // Cryptographic operations
    action Encrypt appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action Decrypt appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action Sign appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action Verify appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action GenerateDataKey appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action ReEncrypt appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action GenerateRandom appliesTo {
        principal: [User, Service],
        resource: [Namespace],
        context: ContextShape,
    };

    // Key rotation
    action RotateKey appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action EnableKeyRotation appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action DisableKeyRotation appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    // Aliases
    action CreateAlias appliesTo {
        principal: [User, Service],
        resource: [Namespace],
        context: ContextShape,
    };

    action DeleteAlias appliesTo {
        principal: [User, Service],
        resource: [Alias],
        context: ContextShape,
    };

    // Tags
    action TagResource appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    action UntagResource appliesTo {
        principal: [User, Service],
        resource: [Key],
        context: ContextShape,
    };

    // Listing
    action ListKeys appliesTo {
        principal: [User, Service],
        resource: [Namespace],
        context: ContextShape,
    };

    action ListAliases appliesTo {
        principal: [User, Service],
        resource: [Namespace],
        context: ContextShape,
    };

    // HSM connections (admin)
    action CreateHsmConnection appliesTo {
        principal: [User],
        resource: [Namespace],
        context: ContextShape,
    };

    action DeleteHsmConnection appliesTo {
        principal: [User],
        resource: [HsmConnection],
        context: ContextShape,
    };

    // ── Context shape ─────────────────────────────────────

    type ContextShape = {
        "operation_request_id"?: String,
        "allow_dependent_data_loss"?: Bool,
        "source_ip"?: String,
        "user_agent"?: String,
        "request_time"?: String,
        "mfa_authenticated"?: Bool,
    };
}
```

---

## Using this schema

This schema is a starting point for an external Cedar PDP that you write
yourself, where you choose the entity types. Check your policies with
`cedar validate` against the schema you deploy, and test them with
`cedar authorize` or the Cedar playground before you rely on them.

KeyRack's authorization request shape is documented in
[`SPEC.md`](./SPEC.md).
