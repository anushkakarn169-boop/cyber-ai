// Deploy as supabase/functions/send-family-alert/index.ts
//   supabase functions deploy send-family-alert --no-verify-jwt
// Secrets: WEBHOOK_SECRET (long random string), FIREBASE_SERVICE_ACCOUNT (whole JSON file)
// Trigger: Database Webhook on family_alerts INSERT, HTTP header x-webhook-secret.
import { createClient } from "npm:@supabase/supabase-js@2";
import { JWT } from "npm:google-auth-library@9";

const db = createClient(
  Deno.env.get("SUPABASE_URL")!,
  JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS")!)["default"],
);
const sa = JSON.parse(Deno.env.get("FIREBASE_SERVICE_ACCOUNT")!);
const google = new JWT({
  email: sa.client_email,
  key: sa.private_key,
  scopes: ["https://www.googleapis.com/auth/firebase.messaging"],
});

Deno.serve(async (req) => {
  const secret = Deno.env.get("WEBHOOK_SECRET");
  if (!secret || req.headers.get("x-webhook-secret") !== secret) {
    return new Response("unauthorized", { status: 401 });
  }
  const { record } = await req.json();

  // Claim the row so the same alert is not sent twice.
  const { data: alert, error } = await db.from("family_alerts")
    .update({ status: "sending" })
    .eq("id", record.id).eq("status", "pending")
    .select().maybeSingle();
  if (error) return new Response(error.message, { status: 500 });
  if (!alert) return new Response("nothing to do");

  const finish = (status: string) =>
    db.from("family_alerts").update({ status }).eq("id", alert.id);

  // Recheck consent right before sending.
  const { data: link } = await db.from("family_connections").select("state")
    .eq("parent_id", alert.owner_id).eq("family_id", alert.recipient_id).maybeSingle();
  if (link?.state !== "active") {
    await finish("cancelled");
    return new Response("revoked");
  }

  const { data: devices } = await db.from("device_tokens")
    .select("installation_id, token").eq("user_id", alert.recipient_id);
  const { token: access } = await google.getAccessToken();
  let sent = 0;

  for (const d of devices ?? []) {
    const res = await fetch(
      `https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${access}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          message: {
            token: d.token,
            notification: {
              title: "CyberSathi",
              body: "A trusted family member has a security alert.",
            },
            data: { event_id: alert.event_id, alert_id: alert.id },
            android: { priority: "high" },
          },
        }),
      },
    );
    if (res.ok) sent++;
    else {
      const body = await res.text();
      console.error("FCM", res.status, body);
      if (body.includes("UNREGISTERED")) {
        await db.from("device_tokens").delete().eq("installation_id", d.installation_id);
      }
    }
  }
  await finish(sent ? "sent" : "failed");
  return new Response(JSON.stringify({ sent }));
});
