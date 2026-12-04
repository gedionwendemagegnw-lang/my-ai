/* Arjun AI server (Cloudflare Worker). Keys live in Cloudflare secrets, never in the app. */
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
  {id: "deepseek", name: "DeepSeek", kind: "openai", key: "DEEPSEEK_API_KEY", model: "DEEPSEEK_MODEL", def: "deepseek-chat", base: "https://api.deepseek.com/chat/completions"},
  {id: "xai", name: "xAI Grok", kind: "openai", key: "XAI_API_KEY", model: "XAI_MODEL", def: "grok-3-mini", base: "https://api.x.ai/v1/chat/completions"},
  {id: "openai", name: "OpenAI", kind: "openai", key: "OPENAI_API_KEY", model: "OPENAI_MODEL", def: "gpt-4o-mini", base: "https://api.openai.com/v1/chat/completions"},
  {id: "anthropic", name: "Claude", kind: "anthropic", key: "ANTHROPIC_API_KEY", model: "ANTHROPIC_MODEL", def: "claude-haiku-5-5", base: "https://api.anthropic.com/v1/messages"},
  {id: "custom", name: "Custom AI", kind: "openai", key: "CUSTOM_API_KEY", model: "CUSTOM_MODEL", def: "", base: ""}
];
var cool = {}, jwks = null, jwksAt = 0;
var enc = new TextEncoder();

function cors(env, req){
  var allow = env.ALLOWED_ORIGIN || "https://gedionwendemagegnw-lang.github.io";
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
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

function providerList(env, needGemini){
  var order = (env.PROVIDER_ORDER || "").split(",").map(function(s){ return s.trim(); }).filter(Boolean);
  var list = PROVIDERS.slice();
  if(order.length){
    list.sort(function(a, b){
      var x = order.indexOf(a.id), y = order.indexOf(b.id);
      return (x < 0 ? 99 : x) - (y < 0 ? 99 : y);
    });
  }
  return list.filter(function(p){
    if(!env[p.key]){ return false; }
    if(p.id === "custom" && !(env.CUSTOM_BASE && env.CUSTOM_MODEL)){ return false; }
    if(needGemini && p.kind !== "gemini"){ return false; }
    return !(cool[p.id] && cool[p.id] > Date.now());
  });
}

async function handleChat(req, env, h){
  var o;
  try{ o = await req.json(); }catch(e){ return json({error: "Bad request."}, 400, h); }
  if(!Array.isArray(o.messages) || !o.messages.length){ return json({error: "No messages."}, 400, h); }
  var list = providerList(env, !!(o.att || o.search));
  if(!list.length){ return json({error: "No AI provider is ready on the server."}, 503, h); }
  var notes = [];
  for(var i = 0; i < list.length; i++){
    var p = list[i];
    try{
      var model = env[p.model] || p.def;
      var q = buildRequest(p.id === "custom" ? Object.assign({}, p, {base: env.CUSTOM_BASE}) : p, env[p.key], model, o);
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
      cool[p.id] = Date.now() + (s === 429 ? 3600000 : s === 401 || s === 403 ? 86400000 : 60000);
      notes.push(p.name + ": " + (s ? "error " + s : e.message));
    }
  }
  return json({error: "All AI providers failed. " + notes.join("; ")}, 502, h);
}

async function handleImage(req, env, h){
  var o;
  try{ o = await req.json(); }catch(e){ return json({error: "Bad request."}, 400, h); }
  var prompt = String(o.prompt || "").trim().slice(0, 1000);
  if(!prompt){ return json({error: "Tell me what to draw."}, 400, h); }
  var notes = [];
  if(env.AI){
    try{
      var r = await env.AI.run("@cf/black-forest-labs/flux-1-schnell", {prompt: prompt, steps: 4});
      if(r && r.image){ return json({mimeType: "image/jpeg", data: r.image, provider: "Cloudflare Flux"}, 200, h); }
      notes.push("Cloudflare: no image came back");
    }catch(e){ notes.push("Cloudflare: " + (e.message || "error")); }
  } else { notes.push("Cloudflare: Workers AI is not connected"); }
  try{
    var res = await fetch("https://image.pollinations.ai/prompt/" + encodeURIComponent(prompt) + "?width=768&height=768&nologo=true");
    var ct = (res.headers.get("Content-Type") || "").split(";")[0];
    if(res.ok && ct.indexOf("image") === 0){
      var bytes = new Uint8Array(await res.arrayBuffer()), bin = "";
      for(var i = 0; i < bytes.length; i += 0x8000){ bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000)); }
      return json({mimeType: ct, data: btoa(bin), provider: "Pollinations"}, 200, h);
    }
    notes.push("Pollinations: error " + res.status);
  }catch(e){ notes.push("Pollinations: " + e.message); }
  return json({error: "Image failed. " + notes.join("; ")}, 502, h);
}

export default {
  async fetch(req, env){
    var h = cors(env, req), url = new URL(req.url);
    if(req.method === "OPTIONS"){ return new Response(null, {status: 204, headers: h}); }
    if(url.pathname === "/health"){
      return json({ok: true, providers: providerList(env, false).map(function(p){ return p.name; }), loginRequired: env.REQUIRE_LOGIN !== "0"}, 200, h);
    }
    if((url.pathname !== "/v1/chat" && url.pathname !== "/v1/image") || req.method !== "POST"){ return json({error: "Not found."}, 404, h); }
    var origin = req.headers.get("Origin") || "";
    if(origin && origin !== (env.ALLOWED_ORIGIN || "https://gedionwendemagegnw-lang.github.io")){ return json({error: "Not allowed."}, 403, h); }
    if(env.REQUIRE_LOGIN !== "0"){
      try{
        var tok = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
        await verifyFirebase(tok, env.FIREBASE_PROJECT_ID || "arjun-514ff");
      }catch(e){ return json({error: e.message}, 401, h); }
    }
    return url.pathname === "/v1/image" ? handleImage(req, env, h) : handleChat(req, env, h);
  }
};
