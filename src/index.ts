/**
 * @sarfarajey/rbac-merge
 *
 * Role-based access control with the Salesforce Profile + Permission Set
 * pattern: a static per-role baseline merged with optional, additive
 * overrides (typically loaded per-user from a database).
 *
 * Design rules:
 *   - Overrides can only ADD capabilities; never remove.
 *   - Unknown roles are denied by default — they do NOT silently fall back
 *     to `defaultRole`. Only `null` / `undefined` use `defaultRole`.
 *   - New capabilities added to the baseline take effect immediately for
 *     all matching roles, with no migration of override records required.
 */

/** A feature → granted capabilities map. */
export type PermissionMap<F extends string = string> = Partial<Record<F, string[]>>;

/** A role → permission map lookup table. */
export type RoleBaseline<
    R extends string = string,
    F extends string = string,
> = Record<R, PermissionMap<F>>;

/** Optional config controlling unknown-role and null-role behaviour. */
export interface PermissionConfig<
    R extends string = string,
    F extends string = string,
> {
    /** Baseline permissions per role. Required. */
    baseline: RoleBaseline<R, F>;
    /** Additive overrides for this specific subject. */
    overrides?: PermissionMap<F>;
    /** Role to apply when `role` is `null` or `undefined`. */
    defaultRole?: R;
}

/**
 * Additive union merge: `merged[feature]` is the de-duplicated union of
 * `base[feature]` and `overrides[feature]`. Overrides cannot remove a
 * capability granted by the baseline.
 */
export function mergePermissions<F extends string>(
    base: PermissionMap<F>,
    overrides: PermissionMap<F> | null | undefined,
): PermissionMap<F> {
    if (!overrides) return base;
    const merged: Record<string, string[]> = { ...(base as Record<string, string[]>) };
    for (const [feature, caps] of Object.entries(overrides)) {
        const existing = merged[feature] ?? [];
        merged[feature] = Array.from(new Set([...existing, ...((caps as string[] | undefined) ?? [])]));
    }
    return merged as PermissionMap<F>;
}

function resolveBaseline<R extends string, F extends string>(
    role: R | null | undefined,
    config: PermissionConfig<R, F>,
): { resolved: PermissionMap<F> | undefined; known: boolean } {
    const { baseline, defaultRole } = config;

    if (role == null) {
        if (defaultRole == null) return { resolved: undefined, known: false };
        const fromDefault = baseline[defaultRole];
        return { resolved: fromDefault, known: fromDefault !== undefined };
    }

    const fromBaseline = baseline[role];
    return { resolved: fromBaseline, known: fromBaseline !== undefined };
}

/**
 * Returns true iff the role has the given capability on the feature.
 *
 * - `role == null` → uses `defaultRole` if provided, otherwise denied
 *   (unless overrides explicitly grant the capability).
 * - Unknown role → denied unless overrides explicitly grant the capability.
 *   This preserves the security invariant that arbitrary strings cannot
 *   inherit `defaultRole`'s permissions.
 */
export function hasPermission<R extends string, F extends string>(
    role: R | null | undefined,
    feature: F,
    capability: string,
    config: PermissionConfig<R, F>,
): boolean {
    const { resolved, known } = resolveBaseline(role, config);
    const overrides = config.overrides;

    if (!known && !overrides) return false;

    const perms = mergePermissions<F>(resolved ?? ({} as PermissionMap<F>), overrides);
    return perms[feature]?.includes(capability) ?? false;
}

/**
 * Returns the effective (merged) permission map for a role.
 *
 * - `role == null` → resolves via `defaultRole`.
 * - Unknown role → returns just the overrides (or empty).
 */
export function getPermissions<R extends string, F extends string>(
    role: R | null | undefined,
    config: PermissionConfig<R, F>,
): PermissionMap<F> {
    const { resolved } = resolveBaseline(role, config);
    return mergePermissions<F>(resolved ?? ({} as PermissionMap<F>), config.overrides);
}
