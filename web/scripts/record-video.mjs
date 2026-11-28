// Records the demo video: drives the built page in headless Chromium, captions each shot, and narrates it with
// the macOS speech synthesiser. Nothing is edited by hand, so the video shows exactly what the page does.
//
//   npm run build && node scripts/record-video.mjs
//
// Needs macOS (`say`), ffmpeg on PATH and a Chromium that Playwright can launch (CHROME_PATH overrides it).
// VOICE picks the `say` voice; NARRATION=off records captions only, for a voice-over added later.
import { chromium } from 'playwright-core'
import { execFileSync, spawn } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const web = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const OUT = resolve(web, '../video/aegis-safe-guard-demo.mp4')
const PORT = 5197
const VOICE = process.env.VOICE ?? 'Luciana'
const NARRATE = process.env.NARRATION !== 'off'
const SIZE = { width: 1920, height: 1080 }
const ZOOM = 1.5 // the page lays out as 1280x720 and is captured at 1080p
const STEP_MS = 520 // the page reveals one step every 520 ms

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

/** Selects a scenario, runs it and brings its verdict into view. */
function scenario(index, steps) {
  return async (page) => {
    await page.evaluate(() => document.querySelector('.picker').scrollIntoView({ behavior: 'smooth', block: 'start' }))
    await sleep(500)
    await page.locator('.tab').nth(index).click()
    await sleep(1400)
    await page.locator('#run').click()
    await sleep(steps * STEP_MS + 500)
    await page.evaluate(() => {
      const row = document.querySelector('.row-verdicts')
      row.style.scrollMarginBottom = '120px'
      row.scrollIntoView({ behavior: 'smooth', block: 'end' })
    })
  }
}

// `say` is what the synthesiser reads (spelled for Portuguese pronunciation); `caption` is what the viewer reads.
const shots = [
  {
    caption: 'AegisSafeGuard: um Guard para tesourarias em Safe que confere o resultado de cada transação.',
    say: 'Este é o Égis Seif Gard, um projeto do Réqui Brasil, na trilha de cibersegurança. Um cofre multissig confia no que os signatários assinam. Quando a interface mente, ou quando as chaves são roubadas, as assinaturas continuam válidas, e o cofre executa.',
    action: async () => {},
  },
  {
    caption: 'Ele não tenta adivinhar se a transação é maliciosa. Compara o cofre antes e depois.',
    say: 'O nosso Gard não tenta adivinhar se uma transação é maliciosa. Ele compara o cofre antes e depois de cada execução. O que foge das regras só passa depois de uma espera, e um signatário pode vetar.',
    action: async () => {},
  },
  {
    caption: 'Os contratos reais do Safe v1.4.1 e do Guard rodam dentro do navegador. Dois cofres iguais, as mesmas transações.',
    say: 'Nesta página, os contratos reais do Seif e do Gard rodam dentro do navegador. São dois cofres idênticos, que recebem as mesmas transações. Só um deles tem o Gard.',
    action: async (page) => {
      await page.evaluate(() => document.querySelector('.picker').scrollIntoView({ behavior: 'smooth', block: 'start' }))
    },
  },
  {
    caption: 'Pagamento de rotina: os dois cofres pagam igual, sem espera.',
    say: 'Primeiro, um pagamento de rotina. Os dois cofres pagam igual. Dentro do limite, o Gard não pede aprovação de ninguém.',
    action: scenario(0, 3),
  },
  {
    caption: 'Assinatura às cegas, o padrão do caso Bybit: as mesmas assinaturas válidas, dois resultados.',
    say: 'Agora, o padrão do caso Baibit. Os signatários assinam, sem saber, uma transação que troca a implementação do cofre. Sem o Gard, o atacante leva os mil éteres. Com o Gard, a mesma transação, com as mesmas assinaturas válidas, é revertida.',
    action: scenario(1, 2),
  },
  {
    caption: 'Chaves roubadas (2 de 3): a perda fica no limite da janela, e o terceiro signatário veta o resto.',
    say: 'E se o ladrão tiver duas das três chaves? Sem o Gard, ele leva tudo. Com o Gard, leva só o limite da janela: dez éteres. O resto precisa ser agendado, com vinte e quatro horas de espera, e o terceiro signatário veta.',
    action: scenario(2, 5),
  },
  {
    caption: 'Aprovação ilimitada de token: barrada antes de o dinheiro sair.',
    say: 'Uma aprovação ilimitada de tôquen também é barrada, antes de o dinheiro sair.',
    action: scenario(3, 2),
  },
  {
    caption: 'O custo: um saque legítimo grande espera 10 minutos com atestação, 24 horas sem ela.',
    say: 'A proteção tem um custo. Um saque legítimo de cem éteres precisa ser agendado. Com a atestação de dois de três atestadores, a espera cai para dez minutos, nunca para zero. E o atestador, sozinho, não move nada.',
    action: scenario(4, 5),
  },
  {
    caption: 'Onde o Guard não protege: um permit assinado fora da cadeia. A demo mostra o limite e como fechá-lo.',
    say: 'E onde o Gard não protege? Um pérmit assinado fora da cadeia drena um cofre com a configuração padrão. Mostramos esse limite na própria demo, junto com a configuração que o fecha.',
    action: scenario(5, 2),
  },
  {
    caption: '45 testes contra o Safe real, 100% de cobertura do Guard, +87 mil de gás por transação. Protótipo sem auditoria.',
    say: 'São quarenta e cinco testes contra os contratos reais do Seif, com cobertura total do Gard, e cada cenário desta página é conferido por teste automatizado. O custo é de cerca de oitenta e sete mil de gás por transação. É um protótipo, sem auditoria. O código e a demo são públicos.',
    action: async (page) => {
      await page.evaluate(() => document.querySelector('.notes').scrollIntoView({ behavior: 'smooth', block: 'start' }))
    },
  },
]

function duration(file) {
  const out = execFileSync('ffprobe', ['-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', file])
  return Number(String(out).trim())
}

async function waitForServer(url) {
  for (let i = 0; i < 50; i++) {
    try {
      if ((await fetch(url)).ok) return
    } catch {}
    await sleep(200)
  }
  throw new Error(`preview server did not start at ${url}`)
}

const work = mkdtempSync(join(tmpdir(), 'aegis-video-'))
const server = spawn('npx', ['vite', 'preview', '--port', String(PORT), '--strictPort'], { cwd: web, stdio: 'ignore' })

try {
  // 1. Narration first: its length sets how long each shot stays on screen.
  for (const [i, shot] of shots.entries()) {
    shot.audio = join(work, `shot-${i}.aiff`)
    execFileSync('say', ['-v', VOICE, '-r', '180', '-o', shot.audio, shot.say])
    shot.length = duration(shot.audio)
  }

  // 2. Drive the page.
  await waitForServer(`http://localhost:${PORT}/`)
  const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {})
  const context = await browser.newContext({ viewport: SIZE, recordVideo: { dir: work, size: SIZE } })
  const page = await context.newPage()
  const t0 = Date.now()
  await page.goto(`http://localhost:${PORT}/`)
  await page.evaluate((zoom) => {
    document.documentElement.style.zoom = String(zoom)
    const caption = document.createElement('div')
    caption.id = 'video-caption'
    caption.style.cssText =
      'position:fixed;left:50%;bottom:22px;transform:translateX(-50%);width:min(1040px,90vw);padding:14px 22px;' +
      'background:rgba(20,33,58,.94);color:#fbfcfd;border-radius:10px;font-size:21px;line-height:1.35;' +
      'font-weight:500;text-align:center;z-index:99;box-shadow:0 12px 30px -12px rgba(0,0,0,.6)'
    document.body.append(caption)
  }, ZOOM)
  await page.evaluate(() => document.fonts.ready)
  await sleep(600)

  for (const shot of shots) {
    shot.start = (Date.now() - t0) / 1000
    await page.evaluate((text) => (document.getElementById('video-caption').textContent = text), shot.caption)
    await shot.action(page)
    const remaining = shot.start + shot.length + 0.7 - (Date.now() - t0) / 1000
    if (remaining > 0) await sleep(remaining * 1000)
  }
  await sleep(800)
  const end = (Date.now() - t0) / 1000
  await context.close()
  await browser.close()

  // 3. Mix the narration at each shot's start time and encode.
  const webm = join(work, readdirSync(work).find((f) => f.endsWith('.webm')))
  const trim = Math.max(0, shots[0].start - 0.3)
  const total = end - trim
  mkdirSync(dirname(OUT), { recursive: true })

  const args = ['-y', '-ss', trim.toFixed(3), '-i', webm]
  const encode = ['-c:v', 'libx264', '-preset', 'slow', '-crf', '21', '-pix_fmt', 'yuv420p', '-r', '25', '-movflags', '+faststart']
  if (NARRATE) {
    for (const shot of shots) args.push('-i', shot.audio)
    const delayed = shots.map((s, i) => `[${i + 1}:a]adelay=${Math.round((s.start - trim) * 1000)}:all=1[a${i}]`)
    const mix = `${shots.map((_, i) => `[a${i}]`).join('')}amix=inputs=${shots.length}:normalize=0[mix]`
    args.push('-filter_complex', [...delayed, mix].join(';'), '-map', '0:v', '-map', '[mix]', '-c:a', 'aac', '-b:a', '128k')
  }
  args.push(...encode, '-t', total.toFixed(3), OUT)
  execFileSync('ffmpeg', args, { stdio: ['ignore', 'ignore', 'inherit'] })

  console.log(`wrote ${OUT}`)
  console.log(`length ${duration(OUT).toFixed(1)} s (limit: 180 s)`)
  for (const s of shots) console.log(`  ${(s.start - trim).toFixed(1).padStart(6)} s  ${s.caption.slice(0, 70)}`)
} finally {
  server.kill()
  rmSync(work, { recursive: true, force: true })
}
