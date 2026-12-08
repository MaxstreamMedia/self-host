BEGIN;

CREATE TABLE IF NOT EXISTS public.user_entitlements (
    user_id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    plan_code text NOT NULL DEFAULT 'free',
    status text NOT NULL DEFAULT 'inactive',
    max_profiles integer NOT NULL DEFAULT 1 CHECK (max_profiles BETWEEN 1 AND 6),
    allow_custom_addons boolean NOT NULL DEFAULT false,
    allow_custom_plugins boolean NOT NULL DEFAULT false,
    payment_provider text,
    external_customer_id text,
    external_subscription_id text,
    current_period_end timestamp with time zone,
    updated_at timestamp with time zone NOT NULL DEFAULT now()
);

ALTER TABLE public.user_entitlements ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Users can read own entitlement" ON public.user_entitlements;
CREATE POLICY "Users can read own entitlement"
    ON public.user_entitlements
    FOR SELECT
    TO authenticated
    USING (auth.uid() = user_id);

REVOKE ALL ON TABLE public.user_entitlements FROM PUBLIC, anon;
REVOKE INSERT, UPDATE, DELETE ON TABLE public.user_entitlements FROM authenticated;
GRANT SELECT ON TABLE public.user_entitlements TO authenticated;
GRANT ALL ON TABLE public.user_entitlements TO service_role;

CREATE OR REPLACE FUNCTION public.get_my_entitlement()
RETURNS TABLE(
    plan_code text,
    status text,
    max_profiles integer,
    allow_custom_addons boolean,
    allow_custom_plugins boolean,
    current_period_end timestamp with time zone,
    is_active boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, auth, pg_temp
AS $function$
declare
    v_user_id uuid := auth.uid();
    v_row public.user_entitlements%rowtype;
    v_active boolean;
begin
    if v_user_id is null then
        return query
        select 'free'::text, 'inactive'::text, 1, false, false, null::timestamptz, false;
        return;
    end if;

    select *
    into v_row
    from public.user_entitlements
    where user_id = v_user_id;

    if not found then
        return query
        select 'free'::text, 'inactive'::text, 1, false, false, null::timestamptz, false;
        return;
    end if;

    v_active := v_row.status = 'active'
        and (v_row.current_period_end is null or v_row.current_period_end > now());

    if not v_active then
        return query
        select
            v_row.plan_code,
            v_row.status,
            1,
            false,
            false,
            v_row.current_period_end,
            false;
        return;
    end if;

    return query
    select
        v_row.plan_code,
        v_row.status,
        greatest(1, least(6, v_row.max_profiles)),
        v_row.allow_custom_addons,
        v_row.allow_custom_plugins,
        v_row.current_period_end,
        true;
end;
$function$;

REVOKE ALL ON FUNCTION public.get_my_entitlement() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_my_entitlement() TO authenticated;

INSERT INTO nuvio_migrations.schema_migrations (version)
VALUES ('00000000000012')
ON CONFLICT (version) DO NOTHING;

COMMIT;
