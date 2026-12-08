// Razorpay webhook handler for MaxStream profile management plans.
// Verifies X-Razorpay-Signature (HMAC-SHA256) and updates public.user_entitlements.
//
// Required env vars:
//   SUPABASE_URL
//   SUPABASE_SERVICE_ROLE_KEY
//   RAZORPAY_WEBHOOK_SECRET
//
// Razorpay Payment Link / Subscription `notes` expected:
//   user_id: "<supabase-auth-uuid>"
//   plan_code: "base_29" | "plus_39" | "family_59" (optional, defaults to "base_29")
//   max_profiles: "1".."6" (optional override)
//   allow_custom_addons: "true" | "false" (optional, defaults to false)
//   allow_custom_plugins: "true" | "false" (optional, defaults to false)

import { serve } from "https://deno.land/std@0.224.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.108.2";

function timingSafeEqualHex(a: string, b: string): boolean {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
}

async function computeHmacSha256Hex(secret: string, body: string): Promise<string> {
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
    );
    const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(body));
    return Array.from(new Uint8Array(sig))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
}

function resolvePlanDefaults(planCode: string): { maxProfiles: number } {
    switch (planCode) {
        case "family_59":
            return { maxProfiles: 4 };
        case "plus_39":
            return { maxProfiles: 2 };
        default:
            return { maxProfiles: 1 };
    }
}

serve(async (req: Request) => {
    if (req.method !== "POST") {
        return new Response("Method not allowed", { status: 405 });
    }

    const webhookSecret = Deno.env.get("RAZORPAY_WEBHOOK_SECRET") ?? "";
    const supabaseUrl = Deno.env.get("SUPABASE_URL") ?? "";
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";

    if (!webhookSecret || !supabaseUrl || !serviceRoleKey) {
        return new Response("Server misconfigured", { status: 500 });
    }

    const rawBody = await req.text();
    const signature = req.headers.get("x-razorpay-signature") ?? "";
    const expected = await computeHmacSha256Hex(webhookSecret, rawBody);

    if (!signature || !timingSafeEqualHex(signature.toLowerCase(), expected.toLowerCase())) {
        return new Response("Invalid signature", { status: 401 });
    }

    const payload = JSON.parse(rawBody);
    const event = String(payload?.event ?? "");
    const subEntity = payload?.payload?.subscription?.entity;
    const payEntity = payload?.payload?.payment?.entity;
    const notes = subEntity?.notes ?? payEntity?.notes ?? {};

    const userId = typeof notes.user_id === "string" ? notes.user_id.trim() : "";
    if (!userId) {
        return new Response(JSON.stringify({ ignored: true, reason: "missing notes.user_id" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
        });
    }

    const planCode = typeof notes.plan_code === "string" && notes.plan_code.trim()
        ? notes.plan_code.trim()
        : "base_29";
    const defaults = resolvePlanDefaults(planCode);
    const parsedMaxProfiles = Number.parseInt(String(notes.max_profiles ?? ""), 10);
    const maxProfiles = Number.isFinite(parsedMaxProfiles)
        ? Math.max(1, Math.min(6, parsedMaxProfiles))
        : defaults.maxProfiles;

    const allowCustomAddons = String(notes.allow_custom_addons ?? "false").toLowerCase() === "true";
    const allowCustomPlugins = String(notes.allow_custom_plugins ?? "false").toLowerCase() === "true";

    const nowSec = Math.floor(Date.now() / 1000);
    const periodEndSec = typeof subEntity?.current_end === "number"
        ? subEntity.current_end
        : nowSec + 30 * 24 * 60 * 60;

    let status = "active";
    if (event === "subscription.halted" || event === "payment.failed") {
        status = "past_due";
    } else if (event === "subscription.cancelled" || event === "subscription.completed") {
        status = "cancelled";
    } else if (
        event !== "subscription.activated" &&
        event !== "subscription.charged" &&
        event !== "payment.captured" &&
        event !== "payment_link.paid"
    ) {
        return new Response(JSON.stringify({ ignored: true, event }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
        });
    }

    const supabase = createClient(supabaseUrl, serviceRoleKey);
    const { error } = await supabase.from("user_entitlements").upsert({
        user_id: userId,
        plan_code: planCode,
        status,
        max_profiles: maxProfiles,
        allow_custom_addons: allowCustomAddons,
        allow_custom_plugins: allowCustomPlugins,
        payment_provider: "razorpay",
        external_customer_id: subEntity?.customer_id ?? payEntity?.customer_id ?? null,
        external_subscription_id: subEntity?.id ?? payEntity?.id ?? null,
        current_period_end: new Date(periodEndSec * 1000).toISOString(),
        updated_at: new Date().toISOString(),
    });

    if (error) {
        return new Response(JSON.stringify({ error: error.message }), {
            status: 500,
            headers: { "Content-Type": "application/json" },
        });
    }

    return new Response(JSON.stringify({ ok: true, user_id: userId, status, plan_code: planCode }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
    });
});
