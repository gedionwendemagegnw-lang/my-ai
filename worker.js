/* Arjun AI server (Cloudflare Worker).
   - Keys you save in the app are stored here, encrypted, in Cloudflare KV (binding name: KEYS).
   - Keys you add as Cloudflare secrets (GEMINI_API_KEY, GROQ_API_KEY, ...) also work.
   - The app never sees a saved key again. */
var PROVIDERS = [
  {id: "gemini", name: "Gemini", kind: "gemini", key: "GEMINI_API_KEY", model: "GEMINI_MODEL", def: "gemini-3.5-flash-lite", base: "https://generativelanguage.googleapis.com/v1beta/models/"},
  {id: "groq", name: "Groq", kind: "openai", key: "GROQ_API_KEY", model: "GROQ_MODEL", def: "llama-3.3-70b-versatile", base: "https://api.groq.com/openai/v1/chat/completions"},
  {id: "openrouter", name: "OpenRouter", kind: "openai", key: "OPENROUTER_API_KEY", model: "OPENROUTER_MODEL", def: "google/gemma-4-31b-it:free", base: "https://openrouter.ai/api/v1/chat/completions"},
  {id: "mistral", name: "Mistral", kind: "openai", key: "MISTRAL_API_KEY", model: "MISTRAL_MODEL", def: "mistral-small-latest", base: "https://api.mistral.ai/v1/chat/completions"},
  {id: "cerebras", name: "Cerebras", kind: "openai", key: "CEREBRAS_API_KEY", model: "CEREBRAS_MODEL", def: "llama-3.3-70b", base: "https://api.cerebras.ai/v1/chat/completions"},
  {id: "sambanova", name: "SambaNova", kind: "openai", key: "SAMBANOVA_API_KEY", model: "SAMBANOVA_MODEL", def: "Meta-Llama-3.3-70B-Instruct", base: "https://api.sambanova.ai/v1/chat/completions"},
  {id: "nvidia", name: "NVIDIA NIM", kind: "openai", key: "NVIDIA_API_KEY", model: "NVIDIA_MODEL", def: "meta/llama-3.3-70b-instruct", base: "https://integrate.api.nvidia.com/v1/chat/completions"},
  {id: "huggingface", name: "Hugging Face", kind: "openai", key: "HUGGINGFACE_API_KEY", model: "HUGGINGFACE_MODEL", def: "meta-llama/Llama-3.3-70B-Instruct", base: "https://router.huggingface.co/v1/chat/completions"},
  {id: "together", name: "Together AI", kind: "openai", key: "TOGETHER_API_KEY", model: "TOGETHER_MODEL", def: "meta-llama/Llama-3.3-70B-Instruct-Turbo", base: "https://api.together.xyz/v1/chat/completions"},
  {id: "fireworks", name: "Fireworks AI", kind: "openai", key: "FIREWORKS_API_KEY", model: "FIREWORKS_MODEL", def: "accounts/fireworks/models/llama-v3p3-70b-instruct", base: "https://api.fireworks.ai/inference/v1/chat/completions"},
  {id: "perplexity", name: "Perplexity", kind: "openai", key: "PERPLEXITY_API_KEY", model: "PERPLEXITY_MODEL", def: "sonar", base: "https://api.perplexity.ai/chat/completions"},
  {id: "deepseek", name: "DeepSeek", kind: "openai", key: "DEEPSEEK_API_KEY", model: "DEEPSEEK_MODEL", def: "deepseek-chat", base: "https://api.deepseek.com/chat/completions"},
  {id: "xai", name: "xAI Grok", kind: "openai", key: "XAI_API_KEY", model: "XAI_MODEL", def: "grok-3-mini", base: "https://api.x.ai/v1/chat/completions"},
  {id: "openai", name: "OpenAI", kind: "openai", key: "OPENAI_API_KEY", model: "OPENAI_MODEL", def: "gpt-4o-mini", base: "https://api.openai.com/v1/chat/completions"},
  {id: "anthropic", name: "Claude", kind: "anthropic", key: "ANTHROPIC_API_KEY", model: "ANTHROPIC_MODEL", def: "claude-haiku-5-5", base: "https://api.anthropic.com/v1/messages"}
];
var cool = {}, jwks = null, jwksAt = 0;
var enc = new TextEncoder();

function cors(env, req){
  var allow = env.ALLOWED_ORIGIN || "https://gedionwendemagegnw-lang.github.io";
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "POST, GET, DELETE, OPTIONS",
    "Vary": "Origin"
  };
}
function json(obj, status, headers){
  return new Response(JSON.stringify(obj), {status: status, headers: Object.assign({"Content-Type": "application/json"}, headers)});
}
function b64u(s){
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while(s.length % 4){ s += "="; }
  var bin = atob(s), out = new Uint8Array(bin.length);
  for(var i = 0; i < bin.length; i++){ out[i] = bin.charCodeAt(i); }
  return out;
}
function jparse(s){ return JSON.parse(new TextDecoder().decode(b64u(s))); }
function toB64(u8){ var s = ""; for(var i = 0; i < u8.length; i++){ s += String.fromCharCode(u8[i]); } return btoa(s); }
function fromB64(s){ var bin = atob(s), o = new Uint8Array(bin.length); for(var i = 0; i < bin.length; i++){ o[i] = bin.charCodeAt(i); } return o; }

async function verifyFirebase(token, projectId){
  var parts = String(token || "").split(".");
  if(parts.length !== 3){ throw new Error("Please sign in again."); }
  var head = jparse(parts[0]), pay = jparse(parts[1]), now = Math.floor(Date.now() / 1000);
  if(head.alg !== "RS256"){ throw new Error("Bad sign-in token."); }
  if(pay.aud !== projectId || pay.iss !== "https://securetoken.google.com/" + projectId || !pay.sub || pay.exp < now || pay.iat > now + 300){ throw new Error("Sign-in expired. Please sign in again."); }
  if(!jwks || Date.now() - jwksAt > 3600000){
    var r = await fetch("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com");
    jwks = await r.json(); jwksAt = Date.now();
  }
  var jwk = (jwks.keys || []).filter(function(k){ return k.kid === head.kid; })[0];
  if(!jwk){ throw new Error("Unknown sign-in key."); }
  var key = await crypto.subtle.importKey("jwk", jwk, {name: "RSASSA-PKCS1-v1_5", hash: "SHA-256"}, false, ["verify"]);
  var ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64u(parts[2]), enc.encode(parts[0] + "." + parts[1]));
  if(!ok){ throw new Error("Bad sign-in token."); }
  return pay;
}

/* Who is calling: a signed-in web user, or the phone app with its private token. */
async function authUser(req, env){
  var tok = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if(env.APP_TOKEN && tok === env.APP_TOKEN){ return "app"; }
  if(env.REQUIRE_LOGIN === "0"){ return "anon"; }
  var pay = await verifyFirebase(tok, env.FIREBASE_PROJECT_ID || "arjun-514ff");
  return pay.sub;
}

/* ---- saved keys: encrypted, kept in Cloudflare KV ---- */
async function aesKey(env){
  var raw = await crypto.subtle.digest("SHA-256", enc.encode("arjun-keys:" + (env.KEY_SECRET || "please-set-KEY_SECRET")));
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function sealStr(env, plain){
  var iv = crypto.getRandomValues(new Uint8Array(12));
  var ct = new Uint8Array(await crypto.subtle.encrypt({name: "AES-GCM", iv: iv}, await aesKey(env), enc.encode(plain)));
  var all = new Uint8Array(12 + ct.length); all.set(iv, 0); all.set(ct, 12);
  return toB64(all);
}
async function openStr(env, sealed){
  var all = fromB64(sealed);
  var pt = await crypto.subtle.decrypt({name: "AES-GCM", iv: all.slice(0, 12)}, await aesKey(env), all.slice(12));
  return new TextDecoder().decode(pt);
}
async function loadUser(env, uid){
  if(!env.KEYS){ return {v: 1, keys: {}, prefs: {}}; }
  var raw = await env.KEYS.get("u:" + uid);
  var rec = raw ? JSON.parse(raw) : {v: 1, keys: {}, prefs: {}};
  rec.keys = rec.keys || {}; rec.prefs = rec.prefs || {};
  return rec;
}
async function saveUser(env, uid, rec){
  if(!env.KEYS){ throw new Error("Saving keys needs a KV namespace named KEYS bound to this Worker."); }
  await env.KEYS.put("u:" + uid, JSON.stringify(rec));
}
/* Decrypted view used only inside the Worker. */
async function openKeys(env, rec){
  var out = {};
  var ids = Object.keys(rec.keys);
  for(var i = 0; i < ids.length; i++){
    var e = rec.keys[ids[i]];
    try{ out[ids[i]] = {key: e.k ? await openStr(env, e.k) : "", model: e.model || "", base: e.base || "", kind: e.kind || "", name: e.name || "", custom: !!e.custom}; }catch(x){}
  }
  return out;
}

async function* sseJSON(res){
  var reader = res.body.getReader(), dec = new TextDecoder(), buf = "";
  function lines(chunk){
    var out = [];
    chunk.split(/\r?\n/).forEach(function(l){
      if(l.indexOf("data:") !== 0){ return; }
      var d = l.slice(5).trim();
      if(!d || d === "[DONE]"){ return; }
      try{ out.push(JSON.parse(d)); }catch(e){}
    });
    return out;
  }
  while(true){
    var r = await reader.read();
    if(r.done){ break; }
    buf += dec.decode(r.value, {stream: true});
    var ev = buf.split(/\r?\n\r?\n/);
    buf = ev.pop();
    for(var i = 0; i < ev.length; i++){ var js = lines(ev[i]); for(var k = 0; k < js.length; k++){ yield js[k]; } }
  }
  var rest = lines(buf);
  for(var m = 0; m < rest.length; m++){ yield rest[m]; }
}
async function* texts(res, kind){
  for await (var j of sseJSON(res)){
    var t = "";
    if(kind === "gemini"){
      var ps = j.candidates && j.candidates[0] && j.candidates[0].content && j.candidates[0].content.parts;
      t = (ps || []).map(function(p){ return p.text || ""; }).join("");
    } else if(kind === "anthropic"){
      t = j.type === "content_block_delta" && j.delta && j.delta.text ? j.delta.text : "";
    } else {
      t = j.choices && j.choices[0] && j.choices[0].delta && j.choices[0].delta.content || "";
    }
    if(t){ yield t; }
  }
}

function buildRequest(p, key, model, o){
  var msgs = o.messages;
  if(p.kind === "gemini"){
    var contents = msgs.map(function(m, i){
      var parts = [{text: m.text}];
      if(o.att && i === msgs.length - 1){ parts = [{inlineData: {mimeType: o.att.mime, data: o.att.data}}, {text: m.text}]; }
      return {role: m.role === "assistant" ? "model" : m.role, parts: parts};
    });
    var body = {systemInstruction: {parts: [{text: o.system || ""}]}, contents: contents, generationConfig: {maxOutputTokens: o.maxTokens || 1024, temperature: 0.8}};
    if(o.search){ body.tools = [{google_search: {}}]; }
    return {url: p.base + encodeURIComponent(model) + ":streamGenerateContent?alt=sse", headers: {"Content-Type": "application/json", "x-goog-api-key": key}, body: body};
  }
  var chat = msgs.map(function(m){ return {role: m.role === "model" ? "assistant" : m.role, content: m.text}; });
  if(p.kind === "anthropic"){
    return {url: p.base, headers: {"Content-Type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01"}, body: {model: model, max_tokens: o.maxTokens || 1024, system: o.system || "", stream: true, messages: chat}};
  }
  if(o.system){ chat.unshift({role: "system", content: o.system}); }
  return {url: p.base, headers: {"Content-Type": "application/json", "Authorization": "Bearer " + key}, body: {model: model, messages: chat, stream: true, max_tokens: o.maxTokens || 1024}};
}


function providerList(env, uk, prefs, uid, needGemini, only){
  var out = [];
  PROVIDERS.forEach(function(p){
    var u = uk[p.id];
    var key = (u && u.key) || env[p.key];
    if(!key){ return; }
    out.push({id: p.id, name: p.name, kind: p.kind, base: (u && u.base) || p.base, model: (u && u.model) || env[p.model] || p.def, key: key});
  });
  if(env.CUSTOM_API_KEY && env.CUSTOM_BASE && env.CUSTOM_MODEL){
    out.push({id: "custom", name: "Custom AI", kind: "openai", base: env.CUSTOM_BASE, model: env.CUSTOM_MODEL, key: env.CUSTOM_API_KEY});
  }
  Object.keys(uk).forEach(function(id){
    var u = uk[id];
    if(u.custom && u.key && u.base && u.model){ out.push({id: id, name: u.name || id, kind: u.kind || "openai", base: u.base, model: u.model, key: u.key}); }
  });
  var order = (prefs.order && prefs.order.length ? prefs.order : (env.PROVIDER_ORDER || "").split(",").map(function(s){ return s.trim(); }).filter(Boolean));
  if(order.length){
    out.sort(function(a, b){
      var x = order.indexOf(a.id), y = order.indexOf(b.id);
      return (x < 0 ? 99 : x) - (y < 0 ? 99 : y);
    });
  }
  return out.filter(function(p){
    if(only && p.id !== only){ return false; }
    if(needGemini && p.kind !== "gemini"){ return false; }
    return !(cool[uid + ":" + p.id] && cool[uid + ":" + p.id] > Date.now());
  });
}

async function handleChat(req, env, h, ctx){
  var o;
  try{ o = await req.json(); }catch(e){ return json({error: "Bad request."}, 400, h); }
  if(!Array.isArray(o.messages) || !o.messages.length){ return json({error: "No messages."}, 400, h); }
  var list = providerList(env, ctx.uk, ctx.rec.prefs, ctx.uid, !!(o.att || o.search), o.only || "");
  if(!list.length){ return json({error: "No AI is ready. Add a key in Models and keys, or add a secret in Cloudflare."}, 503, h); }
  var notes = [];
  for(var i = 0; i < list.length; i++){
    var p = list[i];
    try{
      var q = buildRequest(p, p.key, p.model, o);
      var res = await fetch(q.url, {method: "POST", headers: q.headers, body: JSON.stringify(q.body)});
      if(!res.ok){ var er = new Error(p.name + " error " + res.status); er.status = res.status; throw er; }
      var it = texts(res, p.kind)[Symbol.asyncIterator]();
      var first = await it.next();
      if(first.done){ throw new Error(p.name + " sent no answer"); }
      var ts = new TransformStream(), w = ts.writable.getWriter();
      (async function(it, first, w, name){
        try{
          await w.write(enc.encode("data: " + JSON.stringify({t: first.value}) + "\n\n"));
          while(true){
            var n = await it.next();
            if(n.done){ break; }
            await w.write(enc.encode("data: " + JSON.stringify({t: n.value}) + "\n\n"));
          }
          await w.write(enc.encode("data: " + JSON.stringify({done: true, provider: name}) + "\n\n"));
        }catch(e){
          try{ await w.write(enc.encode("data: " + JSON.stringify({error: "The AI stopped early."}) + "\n\n")); }catch(x){}
        }
        try{ await w.close(); }catch(x){}
      })(it, first, w, p.name);
      return new Response(ts.readable, {headers: Object.assign({"Content-Type": "text/event-stream", "Cache-Control": "no-store"}, h)});
    }catch(e){
      var s = e.status;
      cool[ctx.uid + ":" + p.id] = Date.now() + (s === 429 ? 3600000 : s === 401 || s === 403 ? 86400000 : 60000);
      notes.push(p.name + ": " + (s ? "error " + s : e.message));
    }
  }
  return json({error: "All AI providers failed. " + notes.join("; ")}, 502, h);
}

/* ---- images ---- */
async function imgGemini(key, model, prompt){
  var res = await fetch("https://generativelanguage.googleapis.com/v1beta/models/" + encodeURIComponent(model) + ":generateContent", {
    method: "POST",
    headers: {"Content-Type": "application/json", "x-goog-api-key": key},
    body: JSON.stringify({contents: [{parts: [{text: prompt}]}], generationConfig: {responseModalities: ["TEXT", "IMAGE"]}})
  });
  if(!res.ok){ throw new Error("error " + res.status); }
  var d = await res.json();
  var parts = (d.candidates && d.candidates[0] && d.candidates[0].content && d.candidates[0].content.parts) || [];
  var img = parts.filter(function(p){ return p.inlineData || p.inline_data; })[0];
  if(!img){ throw new Error("no image came back"); }
  var inl = img.inlineData || img.inline_data;
  return {mimeType: inl.mimeType || inl.mime_type || "image/png", data: inl.data};
}
async function imgOpenAI(key, model, prompt){
  var res = await fetch("https://api.openai.com/v1/images/generations", {
    method: "POST",
    headers: {"Content-Type": "application/json", "Authorization": "Bearer " + key},
    body: JSON.stringify({model: model, prompt: prompt, size: "1024x1024"})
  });
  if(!res.ok){ throw new Error("error " + res.status); }
  var d = await res.json();
  var it = d.data && d.data[0];
  if(it && it.b64_json){ return {mimeType: "image/png", data: it.b64_json}; }
  if(it && it.url){
    var r2 = await fetch(it.url), bytes = new Uint8Array(await r2.arrayBuffer());
    return {mimeType: "image/png", data: toB64(bytes)};
  }
  throw new Error("no image came back");
}
async function handleImage(req, env, h, ctx){
  var o;
  try{ o = await req.json(); }catch(e){ return json({error: "Bad request."}, 400, h); }
  var prompt = String(o.prompt || "").trim().slice(0, 1000);
  if(!prompt){ return json({error: "Tell me what to draw."}, 400, h); }
  var uk = ctx.uk, order = [];
  function add(id){ if(id && order.indexOf(id) < 0){ order.push(id); } }
  add(o.provider); add(ctx.rec.prefs.imageDefault);
  ["nano-banana", "openai-image", "cloudflare", "pollinations"].forEach(add);
  var notes = [];
  for(var i = 0; i < order.length; i++){
    var id = order[i];
    try{
      var r = null;
      if(id === "nano-banana"){
        var gk = (uk["nano-banana"] && uk["nano-banana"].key) || (uk.gemini && uk.gemini.key) || env.GEMINI_API_KEY;
        if(!gk){ notes.push("Nano Banana: no key"); continue; }
        r = await imgGemini(gk, (uk["nano-banana"] && uk["nano-banana"].model) || env.IMAGE_MODEL || "gemini-2.5-flash-image", prompt);
        r.provider = "Nano Banana";
      } else if(id === "openai-image"){
        var ok2 = (uk["openai-image"] && uk["openai-image"].key) || (uk.openai && uk.openai.key) || env.OPENAI_API_KEY;
        if(!ok2){ notes.push("OpenAI Images: no key"); continue; }
        r = await imgOpenAI(ok2, (uk["openai-image"] && uk["openai-image"].model) || "gpt-image-1", prompt);
        r.provider = "OpenAI Images";
      } else if(id === "cloudflare"){
        if(!env.AI){ notes.push("Cloudflare: Workers AI is not connected"); continue; }
        var cf = await env.AI.run("@cf/black-forest-labs/flux-1-schnell", {prompt: prompt, steps: 4});
        if(!(cf && cf.image)){ notes.push("Cloudflare: no image came back"); continue; }
        r = {mimeType: "image/jpeg", data: cf.image, provider: "Cloudflare Flux"};
      } else if(id === "pollinations"){
        var res = await fetch("https://image.pollinations.ai/prompt/" + encodeURIComponent(prompt) + "?width=768&height=768&nologo=true");
        var ct = (res.headers.get("Content-Type") || "").split(";")[0];
        if(!(res.ok && ct.indexOf("image") === 0)){ notes.push("Pollinations: error " + res.status); continue; }
        var bytes = new Uint8Array(await res.arrayBuffer()), bin = "";
        for(var k = 0; k < bytes.length; k += 0x8000){ bin += String.fromCharCode.apply(null, bytes.subarray(k, k + 0x8000)); }
        r = {mimeType: ct, data: btoa(bin), provider: "Pollinations"};
      } else { continue; }
      return json(r, 200, h);
    }catch(e){ notes.push(id + ": " + (e.message || "error")); }
  }
  return json({error: "Image failed. " + notes.join("; ")}, 502, h);
}

/* ---- voice (keeps the Gemini key on the server) ---- */
async function handleTts(req, env, h, ctx){
  var o;
  try{ o = await req.json(); }catch(e){ return json({error: "Bad request."}, 400, h); }
  var text = String(o.text || "").slice(0, 1500);
  if(!text){ return json({error: "No text."}, 400, h); }
  var key = (ctx.uk.gemini && ctx.uk.gemini.key) || env.GEMINI_API_KEY;
  if(!key){ return json({error: "Voice needs a Gemini key."}, 503, h); }
  var model = env.TTS_MODEL || "gemini-3.1-flash-tts-preview";
  var voices = [o.voice || "Orus", o.voiceFb || "Orus"], last = "voice error";
  for(var i = 0; i < voices.length; i++){
    var res = await fetch("https://generativelanguage.googleapis.com/v1beta/models/" + encodeURIComponent(model) + ":generateContent", {
      method: "POST",
      headers: {"Content-Type": "application/json", "x-goog-api-key": key},
      body: JSON.stringify({
        contents: [{parts: [{text: "Say in " + (o.style || "a warm, clear voice") + ": " + text}]}],
        generationConfig: {responseModalities: ["AUDIO"], speechConfig: {voiceConfig: {prebuiltVoiceConfig: {voiceName: voices[i]}}}}
      })
    });
    if(res.ok){
      var d = await res.json();
      var p = (d.candidates && d.candidates[0] && d.candidates[0].content && d.candidates[0].content.parts || []).filter(function(x){ return x.inlineData; })[0];
      if(p){ return json({data: p.inlineData.data, mimeType: p.inlineData.mimeType || "audio/L16;rate=24000"}, 200, h); }
      last = "no audio came back";
    } else { last = "voice error " + res.status; if(res.status !== 400){ break; } }
  }
  return json({error: last}, 502, h);
}

/* ---- saved keys: list, save, delete ---- */
async function handleKeys(req, env, h, ctx, url){
  var rec = ctx.rec;
  if(req.method === "GET"){
    var list = Object.keys(rec.keys).map(function(id){
      var e = rec.keys[id], u = ctx.uk[id];
      return {id: id, name: e.name || "", model: e.model || "", kind: e.kind || "", custom: !!e.custom, last4: u && u.key ? u.key.slice(-4) : ""};
    });
    return json({keys: list, prefs: rec.prefs, vault: !!env.KEYS}, 200, h);
  }
  if(!env.KEYS){ return json({error: "Saving keys needs a KV namespace named KEYS bound to this Worker."}, 503, h); }
  if(req.method === "DELETE"){
    var did = url.searchParams.get("id") || "";
    delete rec.keys[did];
    await saveUser(env, ctx.uid, rec);
    return json({ok: true}, 200, h);
  }
  var o;
  try{ o = await req.json(); }catch(e){ return json({error: "Bad request."}, 400, h); }
  if(o.op === "prefs"){
    if(typeof o.imageDefault === "string"){ rec.prefs.imageDefault = o.imageDefault.slice(0, 40); }
    if(Array.isArray(o.order)){ rec.prefs.order = o.order.map(String).slice(0, 40); }
    await saveUser(env, ctx.uid, rec);
    return json({ok: true, prefs: rec.prefs}, 200, h);
  }
  var id = String(o.id || "");
  if(!/^[a-z0-9_-]{1,40}$/.test(id)){ return json({error: "Bad id."}, 400, h); }
  var cur = rec.keys[id], isNew = !cur;
  if(isNew && Object.keys(rec.keys).length >= 40){ return json({error: "Too many saved keys."}, 400, h); }
  var e = cur || {};
  if(typeof o.key === "string" && o.key.trim()){
    if(o.key.length > 600){ return json({error: "That key is too long."}, 400, h); }
    e.k = await sealStr(env, o.key.trim());
  }
  if(typeof o.model === "string"){ e.model = o.model.trim().slice(0, 120); }
  if(o.custom){
    e.custom = true;
    if(typeof o.name === "string"){ e.name = o.name.trim().slice(0, 60); }
    if(typeof o.kind === "string" && /^(openai|anthropic|gemini)$/.test(o.kind)){ e.kind = o.kind; }
    if(typeof o.base === "string"){
      if(!/^https:\/\//i.test(o.base)){ return json({error: "The address must start with https://"}, 400, h); }
      e.base = o.base.trim().slice(0, 300);
    }
  }
  if(!e.k){ return json({error: "Paste a key first."}, 400, h); }
  rec.keys[id] = e;
  await saveUser(env, ctx.uid, rec);
  return json({ok: true}, 200, h);
}

export default {
  async fetch(req, env){
    var h = cors(env, req), url = new URL(req.url);
    if(req.method === "OPTIONS"){ return new Response(null, {status: 204, headers: h}); }
    if(url.pathname === "/health"){
      var names = PROVIDERS.filter(function(p){ return env[p.key]; }).map(function(p){ return p.name; });
      return json({ok: true, providers: names, vault: !!env.KEYS, loginRequired: env.REQUIRE_LOGIN !== "0"}, 200, h);
    }
    var route = {"/v1/chat": "POST", "/v1/image": "POST", "/v1/tts": "POST", "/v1/keys": "*"}[url.pathname];
    if(!route || (route !== "*" && req.method !== route)){ return json({error: "Not found."}, 404, h); }
    var origin = req.headers.get("Origin") || "";
    if(origin && origin !== (env.ALLOWED_ORIGIN || "https://gedionwendemagegnw-lang.github.io")){ return json({error: "Not allowed."}, 403, h); }
    var uid;
    try{ uid = await authUser(req, env); }catch(e){ return json({error: e.message}, 401, h); }
    var rec = await loadUser(env, uid);
    var ctx = {uid: uid, rec: rec, uk: await openKeys(env, rec)};
    if(url.pathname === "/v1/chat"){ return handleChat(req, env, h, ctx); }
    if(url.pathname === "/v1/image"){ return handleImage(req, env, h, ctx); }
    if(url.pathname === "/v1/tts"){ return handleTts(req, env, h, ctx); }
    return handleKeys(req, env, h, ctx, url);
  }
};
