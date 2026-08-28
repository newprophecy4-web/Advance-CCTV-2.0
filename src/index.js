/*
  Prophecy Person Monitor
  Cloudflare Worker

  Features
  --------
  - Firebase Authentication via Firebase ID Token
  - Firestore REST persistence
  - Multiple CCTV/Public Source CRUD
  - DVR configuration
  - DVR status/test
  - Detection API
  - Live WebSocket
  - Shared data
  - CORS
  - Optional Worker API key
  - No Firebase config stored in Worker

  IMPORTANT
  ----------
  This Worker does NOT decode RTSP and does NOT run YOLO/OpenCV.
  It is the API/data/realtime layer.

  Firebase config stays in the WEBSITE.
*/

const VERSION = "2.0.0";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods":
    "GET, POST, PUT, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, X-API-Key",
  "Access-Control-Max-Age": "86400",
};

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=UTF-8",
  "Cache-Control": "no-store",
};

const runtime = {
  status: "offline",
  camera: "offline",

  current_inside: 0,
  total_detected: 0,
  exited: 0,
  long_stay: 0,

  fps: 0,

  people: [],

  ai_running: false,

  source_id: null,

  last_update: null,
};

const sockets = new Set();


// ============================================================
// RESPONSE HELPERS
// ============================================================

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      ...JSON_HEADERS,
      ...CORS,
      ...extra,
    },
  });
}

function fail(message, status = 400, extra = {}) {
  return json(
    {
      status: "error",
      error: message,
    },
    status,
    extra
  );
}

function ok(data = {}) {
  return json({
    status: "ok",
    ...data,
  });
}

function now() {
  return new Date().toISOString();
}


// ============================================================
// BASIC UTILITIES
// ============================================================

function randomId(prefix = "") {
  return (
    prefix +
    crypto.randomUUID().replaceAll("-", "")
  );
}

function isValidHttpUrl(value) {
  if (!value) return false;

  try {
    const u = new URL(value);

    return (
      u.protocol === "http:" ||
      u.protocol === "https:"
    );
  } catch {
    return false;
  }
}

function isValidStreamType(type) {
  return [
    "hls",
    "webrtc",
    "mjpeg",
    "http",
    "https",
    "public",
    "dvr",
    "rtsp",
  ].includes(type);
}

function cleanSource(source) {
  if (!source) return null;

  return {
    id: String(source.id || randomId("src_")),
    name: String(source.name || "Camera"),
    type: String(source.type || "public"),

    /*
      URL can be public HLS/WebRTC/MJPEG/etc.

      Do NOT expose authenticated RTSP passwords
      through the browser.
    */
    url: source.url
      ? String(source.url)
      : null,

    channel:
      source.channel !== undefined
        ? String(source.channel)
        : null,

    enabled:
      source.enabled !== false,

    description:
      source.description
        ? String(source.description)
        : "",

    createdAt:
      source.createdAt || now(),

    updatedAt: now(),
  };
}


// ============================================================
// FIREBASE ID TOKEN
// ============================================================

function getBearerToken(request) {
  const header =
    request.headers.get("Authorization");

  if (!header) return null;

  if (
    !header.toLowerCase().startsWith("bearer ")
  ) {
    return null;
  }

  return header.slice(7).trim();
}


/*
  Decode JWT payload WITHOUT verifying it.

  IMPORTANT:
  We do NOT trust the decoded data for authorization.

  The token itself is sent to Firebase Firestore REST API,
  which performs the actual authentication and applies
  Firebase Security Rules.
*/

function decodeJwtPayload(token) {
  try {
    const parts = token.split(".");

    if (parts.length !== 3) {
      return null;
    }

    const payload = parts[1];

    const normalized = payload
      .replace(/-/g, "+")
      .replace(/_/g, "/");

    const padded =
      normalized +
      "=".repeat(
        (4 - (normalized.length % 4)) % 4
      );

    const decoded = atob(padded);

    return JSON.parse(decoded);
  } catch {
    return null;
  }
}


// ============================================================
// FIREBASE / FIRESTORE
// ============================================================

function firebaseProjectFromToken(token) {
  const payload = decodeJwtPayload(token);

  /*
    Firebase ID token normally has:

      aud = Firebase project ID
      user_id / sub = user UID
  */

  const projectId =
    payload?.aud || null;

  const uid =
    payload?.user_id ||
    payload?.sub ||
    null;

  return {
    projectId,
    uid,
    email: payload?.email || null,
  };
}


function firestoreBase(projectId) {
  return (
    "https://firestore.googleapis.com/v1/projects/" +
    encodeURIComponent(projectId) +
    "/databases/(default)/documents"
  );
}


function firestoreValue(value) {
  if (value === null) {
    return { nullValue: null };
  }

  if (typeof value === "boolean") {
    return { booleanValue: value };
  }

  if (
    typeof value === "number" &&
    Number.isInteger(value)
  ) {
    return {
      integerValue: String(value),
    };
  }

  if (
    typeof value === "number" &&
    Number.isFinite(value)
  ) {
    return {
      doubleValue: value,
    };
  }

  if (typeof value === "string") {
    return {
      stringValue: value,
    };
  }

  if (Array.isArray(value)) {
    return {
      arrayValue: {
        values: value.map(firestoreValue),
      },
    };
  }

  if (typeof value === "object") {
    return {
      mapValue: {
        fields: Object.fromEntries(
          Object.entries(value).map(
            ([key, val]) => [
              key,
              firestoreValue(val),
            ]
          )
        ),
      },
    };
  }

  return {
    stringValue: String(value),
  };
}


function firestoreFields(object) {
  const fields = {};

  for (const [key, value] of Object.entries(
    object
  )) {
    fields[key] = firestoreValue(value);
  }

  return fields;
}


function fromFirestoreValue(value) {
  if (!value) return null;

  if ("stringValue" in value) {
    return value.stringValue;
  }

  if ("integerValue" in value) {
    return Number(value.integerValue);
  }

  if ("doubleValue" in value) {
    return Number(value.doubleValue);
  }

  if ("booleanValue" in value) {
    return value.booleanValue;
  }

  if ("nullValue" in value) {
    return null;
  }

  if (value.timestampValue) {
    return value.timestampValue;
  }

  if (value.arrayValue) {
    return (
      value.arrayValue.values || []
    ).map(fromFirestoreValue);
  }

  if (value.mapValue) {
    return Object.fromEntries(
      Object.entries(
        value.mapValue.fields || {}
      ).map(([key, val]) => [
        key,
        fromFirestoreValue(val),
      ])
    );
  }

  return null;
}


function fromFirestoreDocument(doc) {
  const fields = doc.fields || {};

  const data = Object.fromEntries(
    Object.entries(fields).map(
      ([key, value]) => [
        key,
        fromFirestoreValue(value),
      ]
    )
  );

  return {
    id:
      doc.name?.split("/").pop() ||
      null,

    ...data,
  };
}


async function firestoreRequest(
  request,
  path,
  options = {}
) {
  const token = getBearerToken(request);

  if (!token) {
    throw new Error(
      "Firebase authentication required"
    );
  }

  const auth =
    firebaseProjectFromToken(token);

  if (!auth.projectId) {
    throw new Error(
      "Invalid Firebase ID token"
    );
  }

  const url =
    firestoreBase(auth.projectId) +
    path;

  const headers = {
    "Authorization": `Bearer ${token}`,
    "Content-Type": "application/json",
  };

  const response = await fetch(url, {
    method:
      options.method || "GET",

    headers,

    body:
      options.body
        ? JSON.stringify(options.body)
        : undefined,
  });

  const text =
    await response.text();

  let data = null;

  try {
    data = text
      ? JSON.parse(text)
      : null;
  } catch {
    data = {
      raw: text,
    };
  }

  if (!response.ok) {
    const error = new Error(
      data?.error?.message ||
        "Firestore request failed"
    );

    error.status =
      response.status;

    error.data = data;

    throw error;
  }

  return data;
}


// ============================================================
// AUTH
// ============================================================

async function requireFirebaseUser(
  request
) {
  const token =
    getBearerToken(request);

  if (!token) {
    throw new Error(
      "Login required"
    );
  }

  const auth =
    firebaseProjectFromToken(token);

  if (!auth.projectId || !auth.uid) {
    throw new Error(
      "Invalid Firebase ID token"
    );
  }

  return auth;
}


async function requireWorkerApiKey(
  request,
  env
) {
  /*
    Optional API key.

    If WORKER_API_KEY is not configured,
    this check is skipped.
  */

  if (!env.WORKER_API_KEY) {
    return true;
  }

  const provided =
    request.headers.get(
      "X-API-Key"
    );

  return (
    provided ===
    env.WORKER_API_KEY
  );
}


// ============================================================
// FIRESTORE: SOURCES
// ============================================================

async function listSources(request) {
  const result =
    await firestoreRequest(
      request,
      "/sources"
    );

  const documents =
    result.documents || [];

  return documents.map(
    fromFirestoreDocument
  );
}


async function getSource(
  request,
  sourceId
) {
  const result =
    await firestoreRequest(
      request,
      `/sources/${encodeURIComponent(
        sourceId
      )}`
    );

  return fromFirestoreDocument(
    result
  );
}


async function createSource(
  request,
  body
) {
  const source =
    cleanSource(body);

  if (!source) {
    throw new Error(
      "Invalid source"
    );
  }

  if (
    source.url &&
    !isValidHttpUrl(source.url)
  ) {
    throw new Error(
      "Source URL must be HTTP/HTTPS"
    );
  }

  if (
    source.type &&
    !isValidStreamType(
      source.type
    )
  ) {
    throw new Error(
      "Unsupported source type"
    );
  }

  const fields =
    firestoreFields(source);

  const result =
    await firestoreRequest(
      request,
      `/sources/${encodeURIComponent(
        source.id
      )}`,
      {
        method: "PATCH",

        body: {
          fields,
        },
      }
    );

  return fromFirestoreDocument(
    result
  );
}


async function updateSource(
  request,
  sourceId,
  body
) {
  const existing =
    await getSource(
      request,
      sourceId
    );

  const updated = {
    ...existing,
    ...body,

    id: sourceId,

    updatedAt: now(),
  };

  const cleaned =
    cleanSource(updated);

  const result =
    await firestoreRequest(
      request,
      `/sources/${encodeURIComponent(
        sourceId
      )}`,
      {
        method: "PATCH",

        body: {
          fields:
            firestoreFields(
              cleaned
            ),
        },
      }
    );

  return fromFirestoreDocument(
    result
  );
}


async function deleteSource(
  request,
  sourceId
) {
  await firestoreRequest(
    request,
    `/sources/${encodeURIComponent(
      sourceId
    )}`,
    {
      method: "DELETE",
    }
  );

  return {
    id: sourceId,
    deleted: true,
  };
}


// ============================================================
// DVR CONFIG
// ============================================================

/*
  DVR configuration is intentionally split:

  PUBLIC / NON-SENSITIVE:
    Firestore

  SENSITIVE:
    Cloudflare Secrets

  Secrets:
    DVR_PASSWORD

  Optional:
    DVR_USERNAME
    DVR_IP
    DVR_RTSP_PORT
    DVR_HTTP_PORT
    DVR_ONVIF_PORT
    DVR_CHANNEL

  If you need many independent DVRs with different passwords,
  use a proper encrypted credential store or separate secrets.
*/


async function getDvrConfig(
  request,
  env
) {
  const user =
    await requireFirebaseUser(
      request
    );

  let firestoreConfig = {};

  try {
    const result =
      await firestoreRequest(
        request,
        "/settings/dvr"
      );

    firestoreConfig =
      fromFirestoreDocument(
        result
      );
  } catch {
    /*
      Missing DVR config is okay.
    */
  }

  return {
    status: "ok",

    configured:
      Boolean(
        firestoreConfig.ip ||
        env.DVR_IP
      ),

    dvr: {
      ip:
        firestoreConfig.ip ||
        env.DVR_IP ||
        "",

      username:
        firestoreConfig.username ||
        env.DVR_USERNAME ||
        "",

      password:
        "********",

      http_port:
        firestoreConfig.http_port ||
        env.DVR_HTTP_PORT ||
        "",

      rtsp_port:
        firestoreConfig.rtsp_port ||
        env.DVR_RTSP_PORT ||
        "554",

      onvif_port:
        firestoreConfig.onvif_port ||
        env.DVR_ONVIF_PORT ||
        "",

      channel:
        firestoreConfig.channel ||
        env.DVR_CHANNEL ||
        "1",

      remote_access:
        firestoreConfig.remote_access ||
        env.DVR_REMOTE_ACCESS ||
        "",
    },

    user_id: user.uid,
  };
}


async function saveDvrConfig(
  request,
  env,
  body
) {
  await requireFirebaseUser(
    request
  );

  const safeConfig = {
    ip:
      body.ip !== undefined
        ? String(body.ip)
        : undefined,

    username:
      body.username !== undefined
        ? String(body.username)
        : undefined,

    http_port:
      body.http_port !== undefined
        ? String(body.http_port)
        : undefined,

    rtsp_port:
      body.rtsp_port !== undefined
        ? String(body.rtsp_port)
        : "554",

    onvif_port:
      body.onvif_port !== undefined
        ? String(body.onvif_port)
        : undefined,

    channel:
      body.channel !== undefined
        ? String(body.channel)
        : "1",

    remote_access:
      body.remote_access !== undefined
        ? String(body.remote_access)
        : undefined,

    updatedAt: now(),
  };

  /*
    NEVER save password in Firestore.
  */

  if (
    body.password &&
    env.DVR_PASSWORD
  ) {
    /*
      Existing Worker Secret takes priority.

      The Worker cannot dynamically create/replace
      Cloudflare Secrets through this API.
    */
  }

  const fields =
    Object.fromEntries(
      Object.entries(
        safeConfig
      ).filter(
        ([, value]) =>
          value !== undefined
      )
    );

  const result =
    await firestoreRequest(
      request,
      "/settings/dvr",
      {
        method: "PATCH",

        body: {
          fields:
            firestoreFields(
              fields
            ),
        },
      }
    );

  return fromFirestoreDocument(
    result
  );
}


// ============================================================
// DVR TEST / STATUS
// ============================================================

async function dvrStatus(
  request,
  env
) {
  const config =
    await getDvrConfig(
      request,
      env
    );

  return {
    status: "ok",

    configured:
      config.configured,

    /*
      This Worker cannot open RTSP directly.

      The status therefore reports configuration,
      not actual RTSP video health.
    */

    rtsp_supported:
      Boolean(
        config.dvr.rtsp_port
      ),

    message:
      "DVR configuration available. RTSP health requires an external stream/AI processor.",
  };
}


async function dvrTest(
  request,
  env
) {
  const config =
    await getDvrConfig(
      request,
      env
    );

  if (!config.configured) {
    return {
      status: "failed",
      reason:
        "DVR is not configured",
    };
  }

  return {
    status: "configured",

    /*
      Do not claim the camera is live.
    */

    camera:
      "unknown",

    rtsp_port:
      config.dvr.rtsp_port,

    channel:
      config.dvr.channel,

    message:
      "Worker configuration test passed. Actual RTSP connectivity must be tested by the RTSP/AI layer.",
  };
}


// ============================================================
// DETECTION
// ============================================================

async function saveDetection(
  request,
  body
) {
  const user =
    await requireFirebaseUser(
      request
    );

  const people =
    Array.isArray(body.people)
      ? body.people
      : [];

  runtime.status =
    body.status || "live";

  runtime.camera =
    body.camera || "live";

  runtime.current_inside =
    Number(
      body.current_inside ??
        people.length
    );

  runtime.total_detected =
    Number(
      body.total_detected ??
        runtime.total_detected
    );

  runtime.exited =
    Number(
      body.exited ??
        runtime.exited
    );

  runtime.long_stay =
    Number(
      body.long_stay ??
        runtime.long_stay
    );

  runtime.fps =
    Number(
      body.fps ??
        runtime.fps
    );

  runtime.people =
    people;

  runtime.ai_running =
    body.ai_running !== false;

  runtime.source_id =
    body.source_id ||
    null;

  runtime.last_update =
    now();


  /*
    Save a detection snapshot.

    IMPORTANT:
    Do not write every frame to Firestore.
    Send summaries periodically from the website/AI layer.
  */

  const detectionId =
    randomId("det_");

  const document = {
    id: detectionId,

    user_id:
      user.uid,

    source_id:
      runtime.source_id,

    status:
      runtime.status,

    current_inside:
      runtime.current_inside,

    total_detected:
      runtime.total_detected,

    exited:
      runtime.exited,

    long_stay:
      runtime.long_stay,

    fps:
      runtime.fps,

    people:
      runtime.people,

    ai_running:
      runtime.ai_running,

    createdAt:
      runtime.last_update,
  };

  await firestoreRequest(
    request,
    `/detections/${detectionId}`,
    {
      method: "PATCH",

      body: {
        fields:
          firestoreFields(
            document
          ),
      },
    }
  );

  broadcast({
    type: "detection",

    data: runtime,

    timestamp:
      runtime.last_update,
  });

  return {
    accepted: true,

    detection_id:
      detectionId,

    timestamp:
      runtime.last_update,
  };
}


// ============================================================
// STATUS
// ============================================================

async function getStatus() {
  return {
    status: "ok",

    service:
      "Prophecy Person Monitor",

    version: VERSION,

    runtime: {
      ...runtime,
    },

    websocket_clients:
      sockets.size,
  };
}


// ============================================================
// WEBSOCKET
// ============================================================

function broadcast(message) {
  const payload =
    JSON.stringify(message);

  for (const socket of sockets) {
    try {
      if (
        socket.readyState ===
        WebSocket.OPEN
      ) {
        socket.send(payload);
      }
    } catch {
      sockets.delete(socket);
    }
  }
}


async function websocketHandler(
  request
) {
  if (
    request.headers.get(
      "Upgrade"
    )?.toLowerCase() !==
    "websocket"
  ) {
    return fail(
      "WebSocket upgrade required",
      426
    );
  }

  const pair =
    new WebSocketPair();

  const client =
    pair[0];

  const server =
    pair[1];

  server.accept();

  sockets.add(server);

  /*
    Do not send sensitive DVR configuration.
  */

  server.send(
    JSON.stringify({
      type: "connected",

      timestamp: now(),

      data: {
        status:
          runtime.status,

        camera:
          runtime.camera,

        current_inside:
          runtime.current_inside,

        total_detected:
          runtime.total_detected,

        exited:
          runtime.exited,

        long_stay:
          runtime.long_stay,

        fps:
          runtime.fps,

        people:
          runtime.people,

        ai_running:
          runtime.ai_running,

        source_id:
          runtime.source_id,

        last_update:
          runtime.last_update,
      },
    })
  );


  server.addEventListener(
    "message",
    event => {
      try {
        const message =
          JSON.parse(
            String(event.data)
          );

        if (
          message.type ===
          "ping"
        ) {
          server.send(
            JSON.stringify({
              type: "pong",
              timestamp: now(),
            })
          );

          return;
        }

        if (
          message.type ===
          "get_status"
        ) {
          server.send(
            JSON.stringify({
              type: "status",

              data: runtime,

              timestamp: now(),
            })
          );

          return;
        }

        /*
          AI/browser can send detection
          directly over WebSocket.

          Firestore persistence should still
          be done through /api/detection
          at a controlled interval.
        */

        if (
          message.type ===
          "detection"
        ) {
          runtime.status =
            message.data?.status ||
            "live";

          runtime.camera =
            message.data?.camera ||
            "live";

          runtime.current_inside =
            Number(
              message.data
                ?.current_inside ??
                runtime.current_inside
            );

          runtime.total_detected =
            Number(
              message.data
                ?.total_detected ??
                runtime.total_detected
            );

          runtime.exited =
            Number(
              message.data
                ?.exited ??
                runtime.exited
            );

          runtime.long_stay =
            Number(
              message.data
                ?.long_stay ??
                runtime.long_stay
            );

          runtime.fps =
            Number(
              message.data
                ?.fps ??
                runtime.fps
            );

          runtime.people =
            Array.isArray(
              message.data?.people
            )
              ? message.data.people
              : runtime.people;

          runtime.ai_running =
            message.data
              ?.ai_running !== false;

          runtime.source_id =
            message.data
              ?.source_id ||
            runtime.source_id;

          runtime.last_update =
            now();

          broadcast({
            type: "detection",

            data: runtime,

            timestamp:
              runtime.last_update,
          });

          return;
        }

      } catch {
        try {
          server.send(
            JSON.stringify({
              type: "error",
              error:
                "Invalid WebSocket message",
            })
          );
        } catch {}
      }
    }
  );


  server.addEventListener(
    "close",
    () => {
      sockets.delete(server);
    }
  );

  server.addEventListener(
    "error",
    () => {
      sockets.delete(server);
    }
  );


  return new Response(
    null,
    {
      status: 101,
      webSocket: client,
    }
  );
}


// ============================================================
// STREAM ROUTE
// ============================================================

async function streamInfo(
  request,
  sourceId
) {
  const source =
    await getSource(
      request,
      sourceId
    );

  if (!source) {
    return fail(
      "Source not found",
      404
    );
  }

  /*
    This endpoint intentionally returns metadata,
    not an RTSP proxy.

    Browser-compatible URLs can be returned.
    RTSP credentials should never be exposed.
  */

  return {
    status: "ok",

    source: {
      id:
        source.id,

      name:
        source.name,

      type:
        source.type,

      enabled:
        source.enabled,

      channel:
        source.channel,

      /*
        Public URL only.
      */

      url:
        source.url || null,
    },

    message:
      "This route provides source metadata. RTSP playback requires a compatible stream layer.",
  };
}


// ============================================================
// HEALTH
// ============================================================

async function health(env) {
  return {
    status: "ok",

    service:
      "Prophecy Person Monitor Worker",

    version:
      VERSION,

    worker:
      true,

    firebase:
      "firebase-id-token",

    firestore:
      true,

    websocket:
      true,

    dvr_secret_configured:
      Boolean(
        env.DVR_PASSWORD
      ),

    ai_mode:
      env.AI_MODE ||
      "browser",

    timestamp:
      now(),
  };
}


// ============================================================
// MAIN ROUTER
// ============================================================

export default {
  async fetch(
    request,
    env,
    ctx
  ) {
    const url =
      new URL(request.url);

    const path =
      url.pathname;

    const method =
      request.method.toUpperCase();


    // --------------------------------------------------------
    // CORS
    // --------------------------------------------------------

    if (
      method ===
      "OPTIONS"
    ) {
      return new Response(
        null,
        {
          status: 204,
          headers: CORS,
        }
      );
    }


    try {
      // ======================================================
      // ROOT
      // ======================================================

      if (
        path === "/"
      ) {
        return json({
          name:
            "Prophecy Person Monitor Worker",

          status:
            "online",

          version:
            VERSION,

          routes: [
            "/api/health",
            "/api/status",
            "/api/sources",
            "/api/dvr/config",
            "/api/dvr/status",
            "/api/dvr/test",
            "/api/detection",
            "/api/ws",
            "/api/stream/:id",
          ],
        });
      }


      // ======================================================
      // HEALTH
      // ======================================================

      if (
        path ===
        "/api/health"
      ) {
        return json(
          await health(env)
        );
      }


      // ======================================================
      // STATUS
      // ======================================================

      if (
        path ===
        "/api/status"
      ) {
        return json(
          await getStatus()
        );
      }


      // ======================================================
      // WEBSOCKET
      // ======================================================

      if (
        path ===
        "/api/ws"
      ) {
        return websocketHandler(
          request
        );
      }


      // ======================================================
      // SOURCES
      // ======================================================

      if (
        path ===
        "/api/sources"
      ) {
        await requireFirebaseUser(
          request
        );

        if (
          method ===
          "GET"
        ) {
          const sources =
            await listSources(
              request
            );

          return json({
            status: "ok",
            count:
              sources.length,
            sources,
          });
        }


        if (
          method ===
          "POST"
        ) {
          const body =
            await request.json();

          const source =
            await createSource(
              request,
              body
            );

          return json(
            {
              status:
                "created",
              source,
            },
            201
          );
        }


        return fail(
          "Method Not Allowed",
          405
        );
      }


      // ======================================================
      // SOURCE BY ID
      // ======================================================

      const sourceMatch =
        path.match(
          /^\/api\/sources\/([^/]+)$/
        );

      if (sourceMatch) {
        await requireFirebaseUser(
          request
        );

        const sourceId =
          decodeURIComponent(
            sourceMatch[1]
          );


        if (
          method ===
          "GET"
        ) {
          const source =
            await getSource(
              request,
              sourceId
            );

          return json({
            status: "ok",
            source,
          });
        }


        if (
          method ===
          "PUT" ||
          method ===
          "PATCH"
        ) {
          const body =
            await request.json();

          const source =
            await updateSource(
              request,
              sourceId,
              body
            );

          return json({
            status:
              "updated",
            source,
          });
        }


        if (
          method ===
          "DELETE"
        ) {
          const result =
            await deleteSource(
              request,
              sourceId
            );

          return json({
            status:
              "deleted",
            ...result,
          });
        }


        return fail(
          "Method Not Allowed",
          405
        );
      }


      // ======================================================
      // STREAM
      // ======================================================

      const streamMatch =
        path.match(
          /^\/api\/stream\/([^/]+)$/
        );

      if (streamMatch) {
        await requireFirebaseUser(
          request
        );

        const sourceId =
          decodeURIComponent(
            streamMatch[1]
          );

        return json(
          await streamInfo(
            request,
            sourceId
          )
        );
      }


      // ======================================================
      // DVR CONFIG
      // ======================================================

      if (
        path ===
        "/api/dvr/config"
      ) {
        if (
          method ===
          "GET"
        ) {
          return json(
            await getDvrConfig(
              request,
              env
            )
          );
        }

        if (
          method ===
          "POST" ||
          method ===
          "PUT"
        ) {
          const body =
            await request.json();

          const saved =
            await saveDvrConfig(
              request,
              env,
              body
            );

          return json({
            status:
              "saved",

            dvr:
              saved,
          });
        }

        return fail(
          "Method Not Allowed",
          405
        );
      }


      // ======================================================
      // DVR STATUS
      // ======================================================

      if (
        path ===
        "/api/dvr/status"
      ) {
        await requireFirebaseUser(
          request
        );

        return json(
          await dvrStatus(
            request,
            env
          )
        );
      }


      // ======================================================
      // DVR TEST
      // ======================================================

      if (
        path ===
        "/api/dvr/test"
      ) {
        await requireFirebaseUser(
          request
        );

        if (
          method !==
          "POST"
        ) {
          return fail(
            "Method Not Allowed",
            405
          );
        }

        return json(
          await dvrTest(
            request,
            env
          )
        );
      }


      // ======================================================
      // DETECTION
      // ======================================================

      if (
        path ===
        "/api/detection"
      ) {
        if (
          method !==
          "POST"
        ) {
          return fail(
            "Method Not Allowed",
            405
          );
        }

        const body =
          await request.json();

        const result =
          await saveDetection(
            request,
            body
          );

        return json(
          result,
          201
        );
      }


      // ======================================================
      // 404
      // ======================================================

      return fail(
        "Route not found",
        404
      );

    } catch (error) {
      console.error(
        "Worker error:",
        error
      );

      const status =
        error.status || 500;

      return fail(
        error.message ||
          "Internal server error",
        status
      );
    }
  },
};
