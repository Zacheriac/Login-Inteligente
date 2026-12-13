/* Cliente web de Login Inteligente. JavaScript plano: no hay nada que instalar.
 *
 * Reglas de seguridad que sigue este archivo:
 *   - NUNCA usa innerHTML con datos del servidor: todo se crea con h() (createElement + textContent).
 *     Así, aunque un nombre de usuario contuviera "<script>", se mostraría como texto.
 *   - No guarda nada en localStorage: la sesión vive en una cookie HttpOnly que JavaScript no puede leer.
 *   - No hay scripts ni estilos en línea (la política CSP del servidor los bloquearía).
 *   - La cara/huella NUNCA pasa por aquí: el navegador habla con tu dispositivo (Windows Hello, celular)
 *     y solo entrega una firma criptográfica.
 */
"use strict";

const app = document.getElementById("app");

// ─────────────────────────────────────────────────────────────
// Utilidades
// ─────────────────────────────────────────────────────────────
function h(etiqueta, atributos = {}, ...hijos) {
  const el = document.createElement(etiqueta);
  for (const [clave, valor] of Object.entries(atributos || {})) {
    if (valor === null || valor === undefined || valor === false) continue;
    if (clave === "clase") el.className = valor;
    else if (clave === "texto") el.textContent = valor;
    else if (clave.startsWith("on")) el.addEventListener(clave.slice(2), valor);
    else if (valor === true) el.setAttribute(clave, "");
    else el.setAttribute(clave, valor);
  }
  for (const hijo of hijos.flat()) {
    if (hijo === null || hijo === undefined || hijo === false) continue;
    el.append(hijo instanceof Node ? hijo : document.createTextNode(String(hijo)));
  }
  return el;
}

async function api(ruta, { metodo = "GET", cuerpo } = {}) {
  const opciones = { method: metodo, credentials: "same-origin", headers: {} };
  if (cuerpo !== undefined) {
    opciones.headers["Content-Type"] = "application/json";
    opciones.body = JSON.stringify(cuerpo);
  }
  let r;
  try {
    r = await fetch(ruta, opciones);
  } catch {
    return { ok: false, status: 0, datos: { detail: "No se pudo conectar con el servidor." } };
  }
  let datos = null;
  try { datos = await r.json(); } catch { /* respuesta sin cuerpo */ }
  return { ok: r.ok, status: r.status, datos };
}

function textoDeError(res, porDefecto = "No se pudo completar la acción.") {
  const d = res.datos && res.datos.detail;
  if (res.status === 429) return "Demasiados intentos. Espera un momento e inténtalo de nuevo.";
  if (typeof d === "string") return d;
  if (Array.isArray(d)) return "Revisa los datos ingresados.";
  if (d && d.mensaje) return d.mensaje;
  return porDefecto;
}

function mensaje(tipo, texto, lista) {
  return h("div", { clase: `mensaje ${tipo}`, role: tipo === "error" ? "alert" : "status" },
    texto, lista && lista.length ? h("ul", {}, lista.map((t) => h("li", { texto: t }))) : null);
}

function fecha(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString("es-PE", { dateStyle: "short", timeStyle: "short" });
}

function pintar(...nodos) {
  app.replaceChildren(...nodos.flat());
  app.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

function campo({ id, etiqueta, tipo = "text", ayuda, autocompletar, maximo, patron, modo, valor, requerido = true }) {
  return h("div", { clase: "campo" },
    h("label", { for: id, texto: etiqueta }),
    h("input", {
      id, name: id, type: tipo, required: requerido, autocomplete: autocompletar || "off",
      maxlength: maximo, pattern: patron, inputmode: modo, value: valor,
      "aria-describedby": ayuda ? `${id}-ayuda` : null,
      spellcheck: "false", autocapitalize: "none",
    }),
    ayuda ? h("div", { clase: "ayuda", id: `${id}-ayuda`, texto: ayuda }) : null);
}

function valores(formulario) {
  return Object.fromEntries(new FormData(formulario).entries());
}

async function conBoton(boton, tarea) {
  boton.disabled = true;
  try { return await tarea(); } finally { boton.disabled = false; }
}

// ─────────────────────────────────────────────────────────────
// WebAuthn: conversión entre el formato JSON del servidor y el del navegador
// ─────────────────────────────────────────────────────────────
const b64uABuffer = (t) => {
  const b64 = t.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(t.length / 4) * 4, "=");
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)).buffer;
};
const bufferAB64u = (b) => {
  let s = "";
  new Uint8Array(b).forEach((x) => { s += String.fromCharCode(x); });
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

function opcionesCreacion(o) {
  return {
    ...o,
    challenge: b64uABuffer(o.challenge),
    user: { ...o.user, id: b64uABuffer(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: b64uABuffer(c.id) })),
  };
}
function opcionesLogin(o) {
  return {
    ...o,
    challenge: b64uABuffer(o.challenge),
    allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: b64uABuffer(c.id) })),
  };
}
function credencialAJson(c) {
  const r = c.response;
  const base = { id: c.id, rawId: bufferAB64u(c.rawId), type: c.type, clientExtensionResults: c.getClientExtensionResults() };
  if (r.attestationObject) {
    return { ...base, response: {
      clientDataJSON: bufferAB64u(r.clientDataJSON),
      attestationObject: bufferAB64u(r.attestationObject),
      transports: r.getTransports ? r.getTransports() : [],
    } };
  }
  return { ...base, response: {
    clientDataJSON: bufferAB64u(r.clientDataJSON),
    authenticatorData: bufferAB64u(r.authenticatorData),
    signature: bufferAB64u(r.signature),
    userHandle: r.userHandle ? bufferAB64u(r.userHandle) : null,
  } };
}

const hayPasskeys = () => !!(window.PublicKeyCredential && navigator.credentials);

function errorDePasskey(e) {
  if (e && e.name === "NotAllowedError") return "Se canceló o venció la verificación en tu dispositivo. Inténtalo de nuevo.";
  if (e && e.name === "InvalidStateError") return "Este dispositivo ya tiene una passkey registrada para tu cuenta.";
  if (e && e.name === "SecurityError") return "El navegador bloqueó la passkey. Abre el sitio como http://localhost:8000 (no 127.0.0.1) o usa HTTPS.";
  return "No se pudo usar la passkey en este dispositivo.";
}

// ─────────────────────────────────────────────────────────────
// Pantalla de entrada: ingresar / crear cuenta
// ─────────────────────────────────────────────────────────────
function panelCapas() {
  return h("aside", { clase: "capas" },
    h("h1", { texto: "Tu cuenta, defendida en capas." }),
    h("p", { texto: "Si una barrera falla, la siguiente sigue en pie. Así protege esta demo tu cuenta:" }),
    h("ol", {},
      [["Entrada", "Validación estricta y límite de intentos por IP."],
       ["Identidad", "Contraseña con Argon2id y un segundo factor."],
       ["Sesión", "Cookie HttpOnly que caduca por inactividad."],
       ["Datos", "Cifrado AES-256-GCM; nunca se muestran completos."],
       ["Detección", "Auditoría encadenada y alertas en vivo."]]
        .map(([t, d]) => h("li", {}, h("strong", { texto: t }), d))));
}

function pantallaEntrada(pestana = "ingresar", aviso = null) {
  const esLogin = pestana === "ingresar";
  const contenido = esLogin ? formLogin() : formRegistro();
  pintar(h("main", { clase: "entrada" },
    panelCapas(),
    h("section", { clase: "formulario" }, h("div", { clase: "tarjeta-form" },
      h("div", { clase: "pestanas", role: "tablist" },
        h("button", { role: "tab", "aria-selected": String(esLogin), onclick: () => pantallaEntrada("ingresar"), texto: "Ingresar" }),
        h("button", { role: "tab", "aria-selected": String(!esLogin), onclick: () => pantallaEntrada("crear"), texto: "Crear cuenta" })),
      aviso ? mensaje(aviso.tipo, aviso.texto) : null,
      contenido))));
}

// ----- Login -----
function formLogin() {
  const zona = h("div", {});
  const form = h("form", { novalidate: true },
    h("h2", { texto: "Ingresa a tu cuenta" }),
    h("div", { id: "error-login" }),
    campo({ id: "username", etiqueta: "Usuario", autocompletar: "username", maximo: 30 }),
    campo({ id: "password", etiqueta: "Contraseña", tipo: "password", autocompletar: "current-password", maximo: 128 }),
    h("button", { clase: "boton ancho", type: "submit", texto: "Continuar" }));

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const boton = form.querySelector("button[type=submit]");
    const v = valores(form);
    const errorZona = form.querySelector("#error-login");
    errorZona.replaceChildren();
    await conBoton(boton, async () => {
      const res = await api("/auth/login", { metodo: "POST", cuerpo: { username: v.username, password: v.password } });
      if (!res.ok) { errorZona.append(mensaje("error", textoDeError(res))); return; }
      if (res.datos.estado === "enrolar_mfa") { pantallaAlta(res.datos); return; }
      pantallaSegundoFactor(res.datos);
    });
  });
  zona.append(form);
  return zona;
}

function pantallaSegundoFactor({ token, metodos }) {
  const errorZona = h("div", {});
  const hijos = [h("h2", { texto: "Verifica que eres tú" }),
    h("p", { clase: "suave", texto: "Tu contraseña es correcta. Falta un segundo paso." }), errorZona];

  if (metodos.includes("passkey") && hayPasskeys()) {
    const boton = h("button", { clase: "boton ancho", type: "button", texto: "Usar mi passkey (rostro, huella o PIN)" });
    boton.addEventListener("click", () => conBoton(boton, async () => {
      errorZona.replaceChildren();
      const op = await api("/auth/login/passkey/opciones", { metodo: "POST", cuerpo: { token } });
      if (!op.ok) { errorZona.append(mensaje("error", textoDeError(op))); return; }
      let cred;
      try { cred = await navigator.credentials.get({ publicKey: opcionesLogin(op.datos) }); }
      catch (e) { errorZona.append(mensaje("error", errorDePasskey(e))); return; }
      const res = await api("/auth/login/passkey", { metodo: "POST", cuerpo: { token, credencial: credencialAJson(cred) } });
      if (!res.ok) { errorZona.append(mensaje("error", textoDeError(res))); return; }
      await irACuenta();
    }));
    hijos.push(h("div", { clase: "opcion recomendada" },
      h("h3", {}, "Passkey", h("span", { clase: "etiqueta", texto: "Recomendado" })),
      h("p", { clase: "suave", texto: "Tu dispositivo verifica tu rostro, huella o PIN. Es la opción que resiste el phishing." }),
      boton));
  } else if (metodos.includes("passkey")) {
    hijos.push(mensaje("aviso", "Este navegador no admite passkeys. Usa un código."));
  }

  const hayTotp = metodos.includes("totp");
  const form = h("form", { novalidate: true, clase: "opcion" },
    h("h3", { texto: hayTotp ? "Código de tu app o de respaldo" : "Código de respaldo" }),
    campo({ id: "codigo", etiqueta: hayTotp ? "Código de 6 dígitos o código de respaldo" : "Código de respaldo (XXXX-XXXX)",
      autocompletar: "one-time-code", maximo: 20, ayuda: "Los códigos de respaldo sirven una sola vez." }),
    h("button", { clase: `boton ${metodos.includes("passkey") ? "secundario" : ""}`, type: "submit", texto: "Verificar código" }));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    errorZona.replaceChildren();
    await conBoton(form.querySelector("button"), async () => {
      const res = await api("/auth/login/mfa", { metodo: "POST", cuerpo: { token, codigo: valores(form).codigo } });
      if (!res.ok) { errorZona.append(mensaje("error", textoDeError(res))); return; }
      await irACuenta(res.datos.metodo === "respaldo" ? res.datos.codigos_respaldo_restantes : null);
    });
  });
  hijos.push(h("div", { style: null }, form));
  hijos.push(h("div", { clase: "acciones" },
    h("button", { clase: "boton secundario chico", type: "button", onclick: () => pantallaEntrada("ingresar"), texto: "Volver" })));
  pintar(h("main", { clase: "entrada" }, panelCapas(), h("section", { clase: "formulario" }, h("div", { clase: "tarjeta-form" }, hijos))));
}

// ----- Registro -----
function formRegistro() {
  const medidor = h("div", { clase: "medidor", "aria-hidden": "true" }, h("span"));
  const textoMedidor = h("div", { clase: "medidor-texto", "aria-live": "polite" });
  const errorZona = h("div", {});
  const form = h("form", { novalidate: true },
    h("h2", { texto: "Crea tu cuenta" }),
    errorZona,
    campo({ id: "username", etiqueta: "Usuario", autocompletar: "username", maximo: 30, ayuda: "3 a 30 letras, números o guion bajo." }),
    campo({ id: "nombre", etiqueta: "Nombre completo", autocompletar: "name", maximo: 100 }),
    campo({ id: "email", etiqueta: "Correo electrónico", tipo: "email", autocompletar: "email", maximo: 254 }),
    h("div", { clase: "fila2" },
      campo({ id: "telefono", etiqueta: "Celular", modo: "numeric", maximo: 11, autocompletar: "tel-national", ayuda: "9 dígitos, empieza con 9." }),
      campo({ id: "dni", etiqueta: "DNI (ficticio)", modo: "numeric", maximo: 8, ayuda: "8 dígitos inventados." })),
    campo({ id: "tarjeta", etiqueta: "Tarjeta (de prueba)", modo: "numeric", maximo: 19, ayuda: "Usa 4111 1111 1111 1111. Nunca pedimos el CVV." }),
    h("div", { clase: "campo" },
      h("label", { for: "password", texto: "Contraseña" }),
      h("input", { id: "password", name: "password", type: "password", required: true, maxlength: 128,
        autocomplete: "new-password", "aria-describedby": "fuerza" }),
      medidor, h("div", { id: "fuerza" }, textoMedidor)),
    h("button", { clase: "boton ancho", type: "submit", texto: "Crear cuenta" }));

  // Medidor en vivo: se consulta al servidor (con una pequeña espera para no saturarlo).
  let espera = null;
  let consulta = 0;
  const etiquetas = { debil: "Débil", media: "Media", fuerte: "Fuerte" };
  form.querySelector("#password").addEventListener("input", () => {
    clearTimeout(espera);
    const pw = form.querySelector("#password").value;
    if (!pw) { medidor.className = "medidor"; textoMedidor.replaceChildren(); return; }
    espera = setTimeout(async () => {
      const v = valores(form);
      const mia = ++consulta;
      const res = await api("/auth/password/evaluar", { metodo: "POST", cuerpo: {
        password: v.password, username: v.username || "", nombre: v.nombre || "",
        email: v.email || "", dni: v.dni || "", telefono: v.telefono || "" } });
      if (mia !== consulta || !res.ok) return;
      medidor.className = `medidor ${res.datos.nivel}`;
      textoMedidor.replaceChildren(h("strong", { texto: `Contraseña ${etiquetas[res.datos.nivel] || ""}` }));
      if (res.datos.sugerencias && res.datos.sugerencias.length) {
        textoMedidor.append(h("ul", {}, res.datos.sugerencias.map((s) => h("li", { texto: s }))));
      }
    }, 350);
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    errorZona.replaceChildren();
    await conBoton(form.querySelector("button[type=submit]"), async () => {
      const res = await api("/auth/registro", { metodo: "POST", cuerpo: valores(form) });
      if (res.ok) { pantallaAlta(res.datos); return; }
      const d = res.datos && res.datos.detail;
      if (d && d.problemas) errorZona.append(mensaje("error", d.mensaje, d.problemas));
      else errorZona.append(mensaje("error", textoDeError(res)));
      window.scrollTo(0, 0);
    });
  });
  return form;
}

// ─────────────────────────────────────────────────────────────
// Alta del segundo factor (passkey o app autenticadora) y códigos de respaldo
// ─────────────────────────────────────────────────────────────
function pantallaAlta(datos) {
  const errorZona = h("div", {});
  const { token } = datos;

  const nombreId = "nombre-passkey";
  const botonPasskey = h("button", { clase: "boton", type: "button", texto: "Crear passkey en este dispositivo" });
  botonPasskey.addEventListener("click", () => conBoton(botonPasskey, async () => {
    errorZona.replaceChildren();
    const op = await api("/auth/enrolar/passkey/opciones", { metodo: "POST", cuerpo: { token } });
    if (!op.ok) { errorZona.append(mensaje("error", textoDeError(op))); return; }
    let cred;
    try { cred = await navigator.credentials.create({ publicKey: opcionesCreacion(op.datos) }); }
    catch (e) { errorZona.append(mensaje("error", errorDePasskey(e))); return; }
    const nombre = document.getElementById(nombreId).value.trim() || "Mi dispositivo";
    const res = await api("/auth/enrolar/passkey", { metodo: "POST", cuerpo: { token, credencial: credencialAJson(cred), nombre } });
    if (!res.ok) { errorZona.append(mensaje("error", textoDeError(res))); return; }
    pantallaCodigos(res.datos.codigos_respaldo);
  }));

  const opcionPasskey = h("div", { clase: "opcion recomendada" },
    h("h3", {}, "Passkey", h("span", { clase: "etiqueta", texto: "Recomendado" })),
    h("p", { clase: "suave", texto: "Usa el rostro, la huella o el PIN de tu dispositivo (Windows Hello, tu celular o una llave USB). Tu cara nunca llega al servidor." }),
    hayPasskeys()
      ? [campo({ id: nombreId, etiqueta: "Nombre del dispositivo", valor: "Este dispositivo", maximo: 40, requerido: false }), botonPasskey]
      : mensaje("aviso", "Este navegador no admite passkeys. Usa la app autenticadora."));

  const formTotp = h("form", { novalidate: true },
    h("p", { clase: "suave", texto: "Alternativa para cualquier dispositivo: Google Authenticator, Microsoft Authenticator, Authy…" }),
    h("p", { texto: "1. Escanea el código QR con la app." }),
    h("img", { clase: "qr", alt: "Código QR para la app autenticadora",
      src: "data:image/svg+xml;charset=utf-8," + encodeURIComponent(datos.qr_svg) }),
    h("p", { clase: "suave" }, "¿No puedes escanear? Escribe esta clave: ", h("span", { clase: "secreto", texto: datos.secreto })),
    h("p", { texto: "2. Escribe el código de 6 dígitos que muestra la app." }),
    campo({ id: "codigo-alta", etiqueta: "Código de 6 dígitos", modo: "numeric", maximo: 6, autocompletar: "one-time-code" }),
    h("button", { clase: "boton secundario", type: "submit", texto: "Activar app autenticadora" }));
  formTotp.addEventListener("submit", async (e) => {
    e.preventDefault();
    errorZona.replaceChildren();
    await conBoton(formTotp.querySelector("button"), async () => {
      const res = await api("/auth/mfa/activar", { metodo: "POST", cuerpo: { token, codigo: valores(formTotp)["codigo-alta"] } });
      if (!res.ok) { errorZona.append(mensaje("error", textoDeError(res, "Código incorrecto. Revisa la hora de tu celular."))); return; }
      pantallaCodigos(res.datos.codigos_respaldo);
    });
  });
  const opcionTotp = h("div", { clase: "opcion" }, h("h3", { texto: "App autenticadora (TOTP)" }), formTotp);

  pintar(h("main", { clase: "entrada" }, panelCapas(),
    h("section", { clase: "formulario" }, h("div", { clase: "tarjeta-form" },
      h("h2", { texto: "Protege tu cuenta con un segundo factor" }),
      h("p", { clase: "suave", texto: "Elige uno. Después podrás agregar el otro desde tu cuenta." }),
      errorZona, h("div", { clase: "opciones-mfa" }, opcionPasskey, opcionTotp)))));
}

function pantallaCodigos(codigos, { alTerminar } = {}) {
  const lista = h("ul", { clase: "codigos", "aria-label": "Códigos de respaldo" }, codigos.map((c) => h("li", { texto: c })));
  const continuar = h("button", { clase: "boton", type: "button", disabled: true,
    texto: alTerminar ? "Listo" : "Ir a iniciar sesión" });
  const confirma = h("input", { type: "checkbox", id: "guardados" });
  confirma.addEventListener("change", () => { continuar.disabled = !confirma.checked; });
  continuar.addEventListener("click", () => (alTerminar ? alTerminar() :
    pantallaEntrada("ingresar", { tipo: "ok", texto: "Cuenta lista. Inicia sesión para continuar." })));

  const copiar = h("button", { clase: "boton secundario chico", type: "button", texto: "Copiar" });
  copiar.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(codigos.join("\n")); copiar.textContent = "Copiados"; }
    catch { copiar.textContent = "No se pudo copiar"; }
  });
  const descargar = h("button", { clase: "boton secundario chico", type: "button", texto: "Descargar .txt" });
  descargar.addEventListener("click", () => {
    const blob = new Blob([`Códigos de respaldo de Login Inteligente\nCada código sirve una sola vez.\n\n${codigos.join("\n")}\n`], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = h("a", { href: url, download: "codigos-de-respaldo.txt" });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  pintar(h("main", { clase: "entrada" }, panelCapas(),
    h("section", { clase: "formulario" }, h("div", { clase: "tarjeta-form" },
      h("h2", { texto: "Guarda tus códigos de respaldo" }),
      mensaje("aviso", "Solo se muestran ahora. Si pierdes tu dispositivo, estos códigos son tu única forma de recuperar la cuenta."),
      lista,
      h("div", { clase: "acciones" }, copiar, descargar),
      h("div", { clase: "campo", style: null }, h("label", {}, confirma, " Ya los guardé en un lugar seguro")),
      continuar))));
}

// ─────────────────────────────────────────────────────────────
// Mi cuenta
// ─────────────────────────────────────────────────────────────
let yo = null;

async function irACuenta(codigosRestantes = null) {
  const res = await api("/me");
  if (!res.ok) { yo = null; pantallaEntrada("ingresar"); return; }
  yo = res.datos;
  pantallaCuenta(codigosRestantes !== null && codigosRestantes <= 3
    ? { tipo: "aviso", texto: `Usaste un código de respaldo. Te quedan ${codigosRestantes}. Genera códigos nuevos desde "Cómo inicias sesión".` }
    : null);
}

function barraSuperior(actual) {
  const salir = h("button", { clase: "boton secundario chico", type: "button", texto: "Cerrar sesión" });
  salir.addEventListener("click", async () => { await api("/auth/logout", { metodo: "POST" }); yo = null; pantallaEntrada("ingresar", { tipo: "ok", texto: "Sesión cerrada." }); });
  const nav = [h("button", { type: "button", "aria-current": actual === "cuenta" ? "page" : null, onclick: () => pantallaCuenta(), texto: "Mi cuenta" })];
  if (yo && yo.rol === "admin") {
    nav.push(h("button", { type: "button", "aria-current": actual === "admin" ? "page" : null, onclick: () => pantallaAdmin("resumen"), texto: "Administración" }));
  }
  return h("header", { clase: "barra" }, h("div", {},
    h("span", { clase: "marca", texto: "Login Inteligente" }), h("nav", { "aria-label": "Principal" }, nav),
    h("span", { clase: "suave", texto: yo ? yo.username : "" }), salir));
}

async function pantallaCuenta(aviso = null) {
  const r = await api("/me");
  if (!r.ok) { yo = null; pantallaEntrada("ingresar"); return; }
  yo = r.datos;
  const seg = yo.seguridad;
  const zonaSeg = h("div", {});

  const avisoSeg = (res) => { zonaSeg.replaceChildren(mensaje("error", textoDeError(res))); };

  const agregar = h("button", { clase: "boton chico", type: "button", texto: "Agregar passkey" });
  agregar.addEventListener("click", () => conBoton(agregar, async () => {
    zonaSeg.replaceChildren();
    const op = await api("/me/passkeys/opciones", { metodo: "POST" });
    if (!op.ok) { avisoSeg(op); return; }
    let cred;
    try { cred = await navigator.credentials.create({ publicKey: opcionesCreacion(op.datos) }); }
    catch (e) { zonaSeg.replaceChildren(mensaje("error", errorDePasskey(e))); return; }
    const nombre = (window.prompt("Ponle un nombre a este dispositivo:", "Mi dispositivo") || "Mi dispositivo").slice(0, 40);
    const res = await api("/me/passkeys", { metodo: "POST", cuerpo: { credencial: credencialAJson(cred), nombre } });
    if (!res.ok) { avisoSeg(res); return; }
    pantallaCuenta({ tipo: "ok", texto: "Passkey agregada." });
  }));

  const regenerar = h("button", { clase: "boton secundario chico", type: "button", texto: "Generar códigos nuevos" });
  regenerar.addEventListener("click", () => conBoton(regenerar, async () => {
    if (!window.confirm("Los códigos anteriores dejarán de funcionar. ¿Continuar?")) return;
    const res = await api("/me/codigos-respaldo", { metodo: "POST" });
    if (!res.ok) { avisoSeg(res); return; }
    pantallaCodigos(res.datos.codigos_respaldo, { alTerminar: () => pantallaCuenta() });
  }));

  const filaPasskey = (p) => {
    const borrar = h("button", { clase: "boton secundario chico", type: "button", texto: "Eliminar" });
    borrar.addEventListener("click", () => conBoton(borrar, async () => {
      if (!window.confirm(`¿Eliminar la passkey "${p.nombre}"?`)) return;
      const res = await api(`/me/passkeys/${p.id}`, { metodo: "DELETE" });
      if (!res.ok) { avisoSeg(res); return; }
      pantallaCuenta({ tipo: "ok", texto: "Passkey eliminada." });
    }));
    return h("li", {},
      h("div", { clase: "grande" }, h("strong", { texto: p.nombre }),
        h("div", { clase: "suave", texto: `Creada ${fecha(p.creado_en)} · Último uso ${fecha(p.ultimo_uso)}` })), borrar);
  };

  pintar(barraSuperior("cuenta"), h("main", { clase: "principal" },
    h("h1", { texto: `Hola, ${yo.nombre.split(" ")[0]}` }),
    aviso ? mensaje(aviso.tipo, aviso.texto) : null,
    h("div", { clase: "rejilla" },
      h("section", { clase: "panel" },
        h("header", {}, h("h2", { texto: "Tus datos" }),
          h("p", { texto: "Se muestran enmascarados. Ni tú ni un administrador ve la tarjeta completa." })),
        h("dl", { clase: "datos" },
          h("dt", { texto: "Usuario" }), h("dd", { texto: yo.username }),
          h("dt", { texto: "Nombre" }), h("dd", { texto: yo.nombre }),
          h("dt", { texto: "Correo" }), h("dd", { texto: yo.email }),
          h("dt", { texto: "Celular" }), h("dd", { texto: yo.telefono }),
          h("dt", { texto: "DNI" }), h("dd", { texto: yo.dni }),
          h("dt", { texto: "Tarjeta" }), h("dd", { texto: yo.tarjeta }),
          h("dt", { texto: "Cuenta creada" }), h("dd", { texto: fecha(yo.creado_en) }))),
      h("section", { clase: "panel" },
        h("header", {}, h("h2", { texto: "Cómo inicias sesión" }),
          h("p", { texto: "Passkey primero; app y códigos de respaldo como alternativa." })),
        zonaSeg,
        h("h3", { texto: "Passkeys" }),
        seg.passkeys.length ? h("ul", { clase: "lista" }, seg.passkeys.map(filaPasskey))
          : h("p", { clase: "suave", texto: "Aún no tienes passkeys." }),
        h("div", { clase: "acciones" }, hayPasskeys() ? agregar : null),
        h("ul", { clase: "lista" },
          h("li", {}, h("div", { clase: "grande" }, h("strong", { texto: "App autenticadora (TOTP)" })),
            h("span", { clase: `insignia ${seg.totp_activo ? "ok" : "info"}`, texto: seg.totp_activo ? "Activa" : "No configurada" })),
          h("li", {}, h("div", { clase: "grande" }, h("strong", { texto: "Códigos de respaldo" }),
              h("div", { clase: "suave", texto: `Te quedan ${seg.codigos_respaldo_restantes} sin usar.` })), regenerar))))));
}

// ─────────────────────────────────────────────────────────────
// Administración
// ─────────────────────────────────────────────────────────────
async function pantallaAdmin(pestana = "resumen", opciones = {}) {
  if (!yo || yo.rol !== "admin") { pantallaCuenta(); return; }
  const contenedor = h("div", {}, h("p", { clase: "suave", texto: "Cargando…" }));
  const pestanas = [["resumen", "Resumen"], ["cuentas", "Cuentas"], ["alertas", "Alertas"], ["auditoria", "Auditoría"]];
  pintar(barraSuperior("admin"), h("main", { clase: "principal" },
    h("h1", { texto: "Administración" }),
    h("div", { clase: "pestanas", role: "tablist" }, pestanas.map(([id, texto]) =>
      h("button", { role: "tab", "aria-selected": String(id === pestana), onclick: () => pantallaAdmin(id), texto }))),
    contenedor));

  const vistas = { resumen: vistaResumen, cuentas: vistaCuentas, alertas: vistaAlertas, auditoria: vistaAuditoria };
  const nodo = await vistas[pestana](opciones);
  contenedor.replaceChildren(...[].concat(nodo));
}

async function vistaResumen() {
  const res = await api("/admin/resumen");
  if (!res.ok) return mensaje("error", textoDeError(res));
  const r = res.datos;
  const u = r.usuarios;
  const cifra = (n, texto, alerta = false) => h("div", { clase: `cifra ${alerta ? "alerta" : ""}` }, h("b", { texto: String(n) }), h("span", { texto }));

  // Gráfico: intentos fallidos de las últimas 24 horas (una barra por hora, hora local).
  const porHora = new Map(r.fallos_por_hora.map((x) => [x.hora, x.n]));
  const ahora = new Date();
  const horas = [];
  for (let i = 23; i >= 0; i--) {
    const d = new Date(ahora.getTime() - i * 3600000);
    horas.push({ d, n: porHora.get(d.toISOString().slice(0, 13)) || 0 });
  }
  const max = Math.max(4, ...horas.map((x) => x.n));
  const W = 520, H = 220, izq = 34, abajo = 24, arriba = 10, ancho = (W - izq) / 24;
  const NS = "http://www.w3.org/2000/svg";
  const s = (tag, attrs, txt) => { const e = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); if (txt !== undefined) e.textContent = txt; return e; };
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, class: "grafico", role: "img",
    "aria-label": `Intentos fallidos por hora, últimas 24 horas. Total: ${horas.reduce((a, x) => a + x.n, 0)}.` });
  for (let k = 0; k <= 4; k++) {
    const y = arriba + (H - abajo - arriba) * (1 - k / 4);
    svg.append(s("line", { x1: izq, x2: W, y1: y, y2: y, class: "linea-eje" }), s("text", { x: izq - 6, y: y + 4, "text-anchor": "end" }, String(Math.round(max * k / 4))));
  }
  horas.forEach((x, i) => {
    const alto = (H - abajo - arriba) * (x.n / max);
    svg.append(s("rect", { x: izq + i * ancho + 2, y: H - abajo - alto, width: ancho - 4, height: alto, class: "barra-dato", rx: 2 }, undefined));
    svg.lastChild.append(s("title", {}, `${x.d.toLocaleTimeString("es-PE", { hour: "2-digit", minute: "2-digit" })}: ${x.n}`));
    if (i % 4 === 0) svg.append(s("text", { x: izq + i * ancho + ancho / 2, y: H - 6, "text-anchor": "middle" }, `${String(x.d.getHours()).padStart(2, "0")}h`));
  });

  const cadena = r.cadena.ok
    ? mensaje("ok", `Cadena de auditoría íntegra: ${r.cadena.eventos} eventos verificados.`)
    : mensaje("error", `¡Cadena de auditoría rota en el evento ${r.cadena.roto_en}! ${r.cadena.motivo}`);

  return [
    cadena,
    h("div", { clase: "cifras" },
      cifra(u.total, "cuentas"), cifra(u.con_passkey, "con passkey"), cifra(u.con_totp, "con app autenticadora"),
      cifra(u.bloqueados, "bloqueadas"), cifra(r.alertas_nuevas, "alertas nuevas", r.alertas_nuevas > 0)),
    h("div", { clase: "rejilla" },
      h("section", { clase: "panel" }, h("header", {}, h("h2", { texto: "Intentos fallidos por hora" }), h("p", { texto: "Últimas 24 horas, hora local." })), svg),
      h("section", { clase: "panel" }, h("header", {}, h("h2", { texto: "Eventos por tipo" }), h("p", { texto: "Últimas 24 horas." })),
        r.eventos_por_tipo.length ? h("ul", { clase: "lista" }, r.eventos_por_tipo.map((e) =>
          h("li", {}, h("span", { clase: "grande mono", texto: e.tipo }), h("strong", { texto: String(e.n) }))))
          : h("p", { clase: "suave", texto: "Sin eventos todavía." }))),
  ];
}

async function vistaCuentas(opciones) {
  const res = await api("/admin/usuarios");
  if (!res.ok) return mensaje("error", textoDeError(res));
  const zona = h("div", {});
  if (opciones && opciones.aviso) zona.append(mensaje(opciones.aviso.tipo, opciones.aviso.texto));

  const accion = async (ruta, confirmacion, textoOk, boton) => {
    if (confirmacion && !window.confirm(confirmacion)) return;
    await conBoton(boton, async () => {
      const r = await api(ruta, { metodo: "POST" });
      if (!r.ok) { zona.prepend(mensaje("error", textoDeError(r))); window.scrollTo(0, 0); return; }
      pantallaAdmin("cuentas", { aviso: { tipo: "ok", texto: textoOk } });
    });
  };

  const verCompleto = async (u, boton) => {
    await conBoton(boton, async () => {
      const r = await api(`/admin/usuarios/${encodeURIComponent(u.id)}/completo`);
      if (!r.ok) { zona.prepend(mensaje("error", textoDeError(r))); window.scrollTo(0, 0); return; }
      const d = r.datos;
      const panel = h("section", { clase: "panel", id: "completos" },
        h("header", {}, h("h2", { texto: `Datos completos de ${d.username}` }),
          h("p", { texto: "Esta consulta quedó registrada en la auditoría con tu usuario. La tarjeta nunca se muestra completa." })),
        h("dl", { clase: "datos" },
          h("dt", { texto: "Nombre" }), h("dd", { texto: d.nombre }), h("dt", { texto: "Correo" }), h("dd", { texto: d.email }),
          h("dt", { texto: "Celular" }), h("dd", { texto: d.telefono }), h("dt", { texto: "DNI" }), h("dd", { texto: d.dni }),
          h("dt", { texto: "Tarjeta" }), h("dd", { texto: d.tarjeta })),
        h("div", { clase: "acciones" }, h("button", { clase: "boton secundario chico", type: "button", texto: "Ocultar", onclick: () => panel.remove() })));
      document.getElementById("completos")?.remove();
      zona.append(panel);
      panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
  };

  const fila = (u) => {
    const esYo = u.id === yo.id;
    const b = (texto, clase, fn) => { const x = h("button", { clase: `boton chico ${clase}`, type: "button", texto }); x.addEventListener("click", () => fn(x)); return x; };
    const acciones = [b("Ver completos", "secundario", (x) => verCompleto(u, x))];
    if (!esYo) {
      acciones.push(u.estado === "bloqueado"
        ? b("Desbloquear", "secundario", (x) => accion(`/admin/usuarios/${u.id}/desbloquear`, null, `Cuenta ${u.username} desbloqueada.`, x))
        : b("Bloquear", "peligro", (x) => accion(`/admin/usuarios/${u.id}/bloquear`, `¿Bloquear la cuenta ${u.username} y cerrar sus sesiones?`, `Cuenta ${u.username} bloqueada.`, x)));
      acciones.push(b("Cerrar sesiones", "secundario", (x) => accion(`/admin/usuarios/${u.id}/revocar-sesiones`, `¿Cerrar todas las sesiones de ${u.username}?`, `Sesiones de ${u.username} cerradas.`, x)));
    }
    return h("tr", {},
      h("td", {}, h("strong", { texto: u.username }), u.rol === "admin" ? h("span", { clase: "etiqueta", texto: "admin" }) : null),
      h("td", { clase: "mono", texto: u.email }), h("td", { clase: "mono", texto: u.telefono }),
      h("td", { clase: "mono", texto: u.dni }), h("td", { clase: "mono", texto: u.tarjeta }),
      h("td", { texto: `${u.passkeys} passkey${u.passkeys === 1 ? "" : "s"}${u.totp_activo ? " + TOTP" : ""}` }),
      h("td", {}, h("span", { clase: `insignia ${u.estado === "activo" ? "ok" : "bloqueado"}`, texto: u.estado === "activo" ? "Activa" : "Bloqueada" })),
      h("td", { texto: fecha(u.creado_en) }),
      h("td", {}, h("div", { clase: "acciones", style: null }, acciones)));
  };

  zona.prepend(h("section", { clase: "panel" },
    h("header", {}, h("h2", { texto: "Cuentas" }), h("p", { texto: "Datos enmascarados. Para ver los completos hace falta haber iniciado sesión hace menos de 10 minutos." })),
    h("div", { clase: "tabla-envoltorio" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Usuario", "Correo", "Celular", "DNI", "Tarjeta", "Acceso", "Estado", "Creada", "Acciones"].map((t) => h("th", { scope: "col", texto: t })))),
      h("tbody", {}, res.datos.map(fila))))));
  return zona;
}

const ETIQUETA_SEVERIDAD = { critica: "Crítica", alta: "Alta", media: "Media", info: "Info" };

async function vistaAlertas(opciones) {
  const solo = !!(opciones && opciones.soloNuevas);
  const res = await api(`/admin/alertas?solo_nuevas=${solo}`);
  if (!res.ok) return mensaje("error", textoDeError(res));
  const filtro = h("input", { type: "checkbox", id: "solo-nuevas", checked: solo });
  filtro.addEventListener("change", () => pantallaAdmin("alertas", { soloNuevas: filtro.checked }));
  const item = (a) => {
    const marcar = h("button", { clase: "boton secundario chico", type: "button", texto: "Marcar como vista" });
    marcar.addEventListener("click", () => conBoton(marcar, async () => {
      await api(`/admin/alertas/${a.id}/vista`, { metodo: "POST" });
      pantallaAdmin("alertas", { soloNuevas: solo });
    }));
    return h("li", {},
      h("span", { clase: `insignia ${a.severidad}`, texto: ETIQUETA_SEVERIDAD[a.severidad] }),
      h("div", { clase: "grande" }, h("strong", { texto: a.tipo.replaceAll("_", " ").toLowerCase() }),
        h("div", { texto: a.descripcion }),
        h("div", { clase: "suave", texto: `${fecha(a.ts)}${a.ip ? ` · IP ${a.ip}` : ""}` })),
      a.estado === "nueva" ? marcar : h("span", { clase: "suave", texto: "Vista" }));
  };
  return h("section", { clase: "panel" },
    h("header", {}, h("h2", { texto: "Alertas de seguridad" })),
    h("div", { clase: "barra-filtros" }, h("label", { for: "solo-nuevas" }, filtro, "Solo nuevas")),
    res.datos.length ? h("ul", { clase: "lista" }, res.datos.map(item))
      : h("p", { clase: "suave", texto: solo ? "No hay alertas nuevas." : "Sin alertas. Prueba fallar un login varias veces para generar una." }));
}

async function vistaAuditoria(opciones) {
  const tipo = (opciones && opciones.tipo) || "";
  const res = await api(`/admin/auditoria?limite=100${tipo ? `&tipo=${encodeURIComponent(tipo)}` : ""}`);
  if (!res.ok) return mensaje("error", textoDeError(res));
  const resultado = h("div", {});
  const verificar = h("button", { clase: "boton chico", type: "button", texto: "Verificar cadena" });
  verificar.addEventListener("click", () => conBoton(verificar, async () => {
    const v = await api("/admin/auditoria/verificar");
    resultado.replaceChildren(v.ok && v.datos.ok
      ? mensaje("ok", `Cadena íntegra: ${v.datos.eventos} eventos verificados.`)
      : mensaje("error", `Cadena rota en el evento ${v.datos && v.datos.roto_en}. ${(v.datos && v.datos.motivo) || ""}`));
  }));
  const filtroTipo = h("input", { type: "text", id: "filtro-tipo", value: tipo, placeholder: "p. ej. LOGIN_FALLO", maxlength: 40, "aria-label": "Filtrar por tipo de evento" });
  const filtrar = h("button", { clase: "boton secundario chico", type: "button", texto: "Filtrar", onclick: () => pantallaAdmin("auditoria", { tipo: filtroTipo.value.trim().toUpperCase() }) });

  return h("section", { clase: "panel" },
    h("header", {}, h("h2", { texto: "Registro de auditoría" }),
      h("p", { texto: "Cada evento guarda la huella del anterior. Si alguien cambia o borra uno, la cadena se rompe." })),
    h("div", { clase: "barra-filtros" }, filtroTipo, filtrar, verificar), resultado,
    h("ol", { clase: "cadena", reversed: true }, res.datos.map((f) =>
      h("li", { clase: "" },
        h("div", {}, h("span", { clase: "tipo", texto: f.tipo }), h("span", { clase: "suave", texto: `  #${f.id} · ${fecha(f.ts)}` })),
        h("div", { clase: "suave", texto: [f.username, f.ip].filter(Boolean).join(" · ") || "—" }),
        h("div", { clase: "detalle", texto: f.detalle === "{}" ? "" : f.detalle }),
        h("div", { clase: "hashes", texto: `huella ${f.hash.slice(0, 12)}… ← anterior ${f.hash_prev.slice(0, 12)}…` })))));
}

// ─────────────────────────────────────────────────────────────
// Arranque: si ya hay sesión, ir a la cuenta; si no, a la entrada.
// ─────────────────────────────────────────────────────────────
(async () => {
  const res = await api("/me");
  if (res.ok) { yo = res.datos; pantallaCuenta(); } else { pantallaEntrada("ingresar"); }
})();
