// RESILIÊNCIA SS - SECURITY DASHBOARD PRO

let fm = FileManager.iCloud()

let file = await DocumentPicker.openFile()
if (!file) return

let content = fm.readString(file).toLowerCase()

// ===============================
// 🔍 REGRAS DE DETECÇÃO
// ===============================
let rules = [
  {
    title: "🌐 PROXY NO WI-FI",
    keys: ["proxy", "http proxy", "socks", "pac file"]
  },
  {
    title: "🔐 VPN / TÚNEL DE REDE",
    keys: ["vpn", "utun", "nevpn", "wireguard", "openvpn", "packet tunnel", "ikev2", "ipsec"]
  },
  {
    title: "📡 DNS ALTERADO",
    keys: ["dns", "1.1.1.1", "8.8.8.8", "8.8.4.4", "quad9", "opendns", "resolver"]
  },
  {
    title: "🧭 POSSÍVEL INTERCEPTAÇÃO (MITM)",
    keys: ["mitm", "ssl error", "certificate", "untrusted", "handshake failure", "trust failure"]
  },
  {
    title: "📶 ALTERAÇÃO DE REDE WI-FI",
    keys: ["wifi", "ssid", "network changed", "dhcp", "gateway", "ip address"]
  }
]

// ===============================
// 📊 ANÁLISE
// ===============================
let results = []
let score = 0

for (let r of rules) {
  let count = 0

  for (let k of r.keys) {
    let regex = new RegExp(k, "g")
    let match = content.match(regex)
    if (match) count += match.length
  }

  if (count > 0) {
    results.push({
      title: r.title,
      count: count
    })

    score += count
  }
}

// ===============================
// 🚨 NÍVEL DE RISCO
// ===============================
let level = "🟢 SEGURO"
let emoji = "OK"

if (score > 5) {
  level = "🟡 ATENÇÃO"
  emoji = "WARNING"
}

if (score > 12) {
  level = "🔴 CRÍTICO"
  emoji = "DANGER"
}

// ===============================
// 🖥️ PAINEL VISUAL
// ===============================
let msg = ""

msg += "━━━━━━━━━━━━━━━━━━━━━━\n"
msg += "🛡 RESILIÊNCIA SS PRO\n"
msg += "NETWORK SECURITY DASHBOARD\n"
msg += "━━━━━━━━━━━━━━━━━━━━━━\n\n"

msg += "📄 ARQUIVO:\n"
msg += file.split("/").pop() + "\n\n"

msg += "🚨 STATUS:\n"
msg += level + " (" + emoji + ")\n\n"

msg += "📊 SCORE DE RISCO:\n"
msg += score + "\n\n"

msg += "━━━━━━━━━━━━━━━━━━━━━━\n"
msg += "🔍 DETECÇÕES ENCONTRADAS\n"
msg += "━━━━━━━━━━━━━━━━━━━━━━\n\n"

if (results.length === 0) {
  msg += "🟢 Nenhuma atividade suspeita detectada\n"
} else {
  for (let r of results) {
    msg += "⚠️ " + r.title + "\n"
    msg += "   └ Ocorrências: " + r.count + "\n\n"
  }
}

msg += "━━━━━━━━━━━━━━━━━━━━━━\n"
msg += "📌 OBSERVAÇÃO\n"
msg += "Este painel analisa apenas arquivos importados (sysdiagnose / logs / reports).\n"
msg += "━━━━━━━━━━━━━━━━━━━━━━"

// ===============================
// 📱 UI
// ===============================
let a = new Alert()
a.title = "RESILIÊNCIA SS PRO"
a.message = msg
a.addAction("OK")
await a.present()
