
import { createClient } from "npm:@supabase/supabase-js@2";
import { JWT } from "npm:google-auth-library@9";

Deno.serve(async (req) => {
  const reply = (data: object, status = 200) =>
    Response.json(data, { status });

  if (req.method !== "POST") {
    return reply({ error: "Method not allowed" }, 405);
  }

  const webhookSecret = Deno.env.get("WEBHOOK_SECRET");

  if (
    !webhookSecret ||
    req.headers.get("x-webhook-secret") !== webhookSecret
  ) {
    return reply({ error: "Unauthorized" }, 401);
  }

  try {
    const body = await req.json();
    const alertId = body.record?.id ?? body.alert_id;

    if (
      typeof alertId !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(alertId)
    ) {
      return reply({ error: "Invalid alert ID" }, 400);
    }

    const keys = JSON.parse(
      Deno.env.get("SUPABASE_SECRET_KEYS") || "{}"
    );

    const dbKey =
      keys.default ||
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const firebaseSecret = Deno.env.get(
      "FIREBASE_SERVICE_ACCOUNT"
    );

    if (!dbKey || !supabaseUrl || !firebaseSecret) {
      console.error("Required server configuration missing");
      return reply({ error: "Server not configured" }, 500);
    }

    const supabase = createClient(supabaseUrl, dbKey);
    const sa = JSON.parse(firebaseSecret);

    const google = new JWT({
      email: sa.client_email,
      key: sa.private_key,
      scopes: [
        "https://www.googleapis.com/auth/firebase.messaging"
      ],
    });

    const { token: accessToken } =
      await google.getAccessToken();

    if (!accessToken) {
      return reply({ error: "Firebase authentication failed" }, 500);
    }

    // Claim pending alert to prevent duplicate processing.
    const { data: alert, error } = await supabase
      .from("family_alerts")
      .update({ status: "sending" })
      .eq("id", alertId)
      .eq("status", "pending")
      .select()
      .maybeSingle();

    if (error) {
      console.error("Alert claim failed");
      return reply({ error: "Database operation failed" }, 500);
    }

    if (!alert) {
      return reply({ message: "No pending alert" });
    }

    let sent = 0;

    const finish = async (status: string) => {
      const { error } = await supabase
        .from("family_alerts")
        .update({ status })
        .eq("id", alert.id)
        .eq("status", "sending");

      if (error) throw new Error("Status update failed");
    };

    const hasConsent = async () => {
      const { data, error } = await supabase
        .from("family_connections")
        .select("state")
        .eq("parent_id", alert.owner_id)
        .eq("family_id", alert.recipient_id)
        .maybeSingle();

      if (error) throw new Error("Consent check failed");

      return data?.state === "active";
    };

    try {
      if (!(await hasConsent())) {
        await finish("cancelled");
        return reply({ message: "Consent inactive" });
      }

      const { data: devices, error: deviceError } =
        await supabase
          .from("device_tokens")
          .select("installation_id, token")
          .eq("user_id", alert.recipient_id);

      if (deviceError) {
        throw new Error("Device lookup failed");
      }

      if (!devices?.length) {
        await finish("failed");
        return reply({ message: "No registered devices" }, 409);
      }

      for (const device of devices) {
        if (!(await hasConsent())) break;

        try {
          const response = await fetch(
            `https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`,
            {
              method: "POST",
              signal: AbortSignal.timeout(10000),
              headers: {
                Authorization: `Bearer ${accessToken}`,
                "Content-Type": "application/json",
              },
              body: JSON.stringify({
                message: {
                  token: device.token,
                  notification: {
                    title: "CyberSathi Security Alert",
                    body: "A trusted family member has a security alert.",
                  },
                  data: {
                    event_id: String(alert.event_id),
                    alert_id: String(alert.id),
                  },
                  android: { priority: "high" },
                },
              }),
            }
          );

          if (response.ok) {
            sent++;
          } else {
            const result = await response.json().catch(() => ({}));

            console.error("FCM status:", response.status);

            const unregistered = result.error?.details?.some(
              (detail: { errorCode?: string }) =>
                detail.errorCode === "UNREGISTERED"
            );

            if (unregistered) {
              await supabase
                .from("device_tokens")
                .delete()
                .eq("installation_id", device.installation_id)
                .eq("token", device.token)
                .eq("user_id", alert.recipient_id);
            }
          }
        } catch {
          console.error("Individual device delivery failed");
        }
      }

      const status = sent > 0
        ? "sent"
        : (await hasConsent()) ? "failed" : "cancelled";

      await finish(status);

      return reply({
        success: sent > 0,
        status,
        sent,
      }, status === "failed" ? 502 : 200);

    } catch {
      await finish(sent > 0 ? "sent" : "failed").catch(() => {
        console.error("Unable to persist final alert status");
      });

      return reply({ error: "Alert processing failed" }, 500);
    }

  } catch {
    console.error("Family alert worker error");

    return reply({
      success: false,
      error: "Internal server error",
    }, 500);
  }
});
