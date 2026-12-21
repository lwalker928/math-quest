import { createClient } from "npm:@supabase/supabase-js@2";

const origin = "https://lwalker928.github.io";
const cors = {
  "Access-Control-Allow-Origin": origin,
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Cache-Control": "no-store",
  "Content-Type": "application/json",
};
const reply = (status: number, body: Record<string, unknown>) =>
  new Response(JSON.stringify(body), { status, headers: cors });

Deno.serve(async (req) => {
  if (req.headers.get("origin") && req.headers.get("origin") !== origin)
    return reply(403, { error: "Origin not permitted." });
  if (req.method === "OPTIONS")
    return new Response(null, { status: 204, headers: cors });
  if (req.method !== "POST")
    return reply(405, { error: "Use POST." });

  try {
    const url = Deno.env.get("SUPABASE_URL");
    const publicKeys = JSON.parse(Deno.env.get("SUPABASE_PUBLISHABLE_KEYS") || "{}");
    const secretKeys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}");
    const publicKey = publicKeys.default || Deno.env.get("SUPABASE_ANON_KEY");
    const secretKey = secretKeys.default || Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !publicKey || !secretKey)
      return reply(500, { error: "Server configuration missing." });

    const auth = { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false };
    const verify = createClient(url, publicKey, { auth });
    const admin = createClient(url, secretKey, { auth });
    const match = req.headers.get("authorization")?.match(/^Bearer (\S+)$/i);
    if (!match) return reply(401, { error: "Sign in first." });
    const { data: identity, error: identityError } = await verify.auth.getUser(match[1]);
    if (identityError || !identity?.user)
      return reply(401, { error: "Sign in again." });
    const teacherId = identity.user.id;
    const { data: teacher, error: teacherError } = await admin.from("profiles")
      .select("role").eq("id", teacherId).maybeSingle();
    if (teacherError) return reply(500, { error: "Could not check account permissions." });
    if (teacher?.role !== "teacher")
      return reply(403, { error: "Teacher account required." });

    let body;
    try { const raw = await req.text(); if (raw.length > 4096) return reply(413, { error: "Request too large." }); body = JSON.parse(raw); }
    catch { return reply(400, { error: "Invalid request." }); }
    if (!body || typeof body !== "object") return reply(400, { error: "Invalid request." });

    const name = typeof body.display_name === "string" ? body.display_name.trim() : "";
    const username = typeof body.username === "string" ? body.username.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";
    const classId = typeof body.class_id === "string" ? body.class_id : "";
    if (!name || name.length > 100 ||
      !/^[a-z0-9][a-z0-9_-]{2,29}$/.test(username) ||
      !/^[\x20-\x7e]{12,64}$/.test(password) ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(classId))
      return reply(400, { error: "Enter a name, a valid 3–30 character username, a 12–64 character password, and a class." });

    const { data: chosenClass, error: classError } = await admin.from("classes")
      .select("id").eq("id", classId).eq("owner_id", teacherId).maybeSingle();
    if (classError) return reply(500, { error: "Could not check class permissions." });
    if (!chosenClass) return reply(403, { error: "Choose a class you own." });

    // Prototype-only internal identity. No invitation email is sent.
    const email = "mq-student-" + username + "@example.com";
    const { data: created, error: createError } = await admin.auth.admin.createUser({
      email, password, email_confirm: true,
      app_metadata: { math_quest_student: true },
    });
    if (createError || !created?.user) {
      if (createError?.code === "email_exists" || createError?.code === "user_already_exists")
        return reply(409, { error: "Username already in use." });
      return reply(400, { error: "Account creation could not be confirmed. Contact the administrator before retrying." });
    }

    const studentId = created.user.id;
    const { error: setupError } = await admin.rpc("mq_setup_new_student", {
      p_teacher_id: teacherId, p_student_id: studentId,
      p_display_name: name, p_class_id: classId,
    });
    if (setupError) {
      // A definite SQL error rolls back both database inserts. Do not delete
      // after an ambiguous transport error, where the transaction may have committed.
      if (/^[0-9A-Z]{5}$/.test(setupError.code || "")) {
        const { error: cleanupError } = await admin.auth.admin.deleteUser(studentId);
        if (!cleanupError)
          return reply(500, { error: "Student setup failed; the new login was removed. Contact the administrator." });
      }
      return reply(500, { error: "Student setup could not be confirmed. Administrator review required before retrying." });
    }
    return reply(201, { student_id: studentId, display_name: name, username });
  } catch {
    return reply(500, { error: "Unable to complete account creation. Contact the administrator before retrying." });
  }
});
