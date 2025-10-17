import './style.css'
import { registerSW } from 'virtual:pwa-register'

registerSW({ immediate: true })

// Settings and persistence
const SETTINGS_KEY = 'mobile-ping-pong.settings'
const STATS_KEY = 'mobile-ping-pong.stats'

type Difficulty = 'easy' | 'normal' | 'hard'

type Settings = {
  sound: boolean
  haptics: boolean
  highRefresh: boolean
  batterySaver: boolean
  theme: 'classic' | 'neon' | 'dark'
  mode: 'single' | 'two'
  difficulty: Difficulty
}

type Stats = {
  gamesPlayed: number
  gamesWon: number
  bestMargin: number
}

function loadSettings(): Settings {
  const raw = localStorage.getItem(SETTINGS_KEY)
  const defaults: Settings = {
    sound: true,
    haptics: true,
    highRefresh: true,
    batterySaver: false,
    theme: 'neon',
    mode: 'single',
    difficulty: 'normal',
  }
  if (!raw) return defaults
  try { return JSON.parse(raw) as Settings } catch { return defaults }
}

function saveSettings(s: Settings) {
  localStorage.setItem(SETTINGS_KEY, JSON.stringify(s))
}

function loadStats(): Stats {
  const raw = localStorage.getItem(STATS_KEY)
  if (!raw) return { gamesPlayed: 0, gamesWon: 0, bestMargin: 0 }
  try { return JSON.parse(raw) as Stats } catch { return { gamesPlayed: 0, gamesWon: 0, bestMargin: 0 } }
}

function saveStats(s: Stats) { localStorage.setItem(STATS_KEY, JSON.stringify(s)) }

// Utilities
const clamp = (v: number, a: number, b: number) => Math.max(a, Math.min(b, v))
const lerp = (a: number, b: number, t: number) => a + (b - a) * t

// Audio
class Sound {
  private ctx: AudioContext | null = null
  private unlocked = false
  private enabledFn: () => boolean

  constructor(enabled: () => boolean) {
    this.enabledFn = enabled
  }

  unlock() {
    if (this.unlocked) return
    try {
      this.ctx = new (window.AudioContext || (window as any).webkitAudioContext)()
      // create a silent buffer to unlock on iOS
      const buffer = this.ctx.createBuffer(1, 1, 22050)
      const node = this.ctx.createBufferSource()
      node.buffer = buffer
      node.connect(this.ctx.destination)
      node.start(0)
      this.unlocked = true
    } catch {}
  }

  beep(f: number, ms = 50, gainVal = 0.02) {
    if (!this.enabledFn() || !this.ctx) return
    const t0 = this.ctx.currentTime
    const osc = this.ctx.createOscillator()
    osc.type = 'sine'
    osc.frequency.value = f
    const gain = this.ctx.createGain()
    gain.gain.value = gainVal
    osc.connect(gain)
    gain.connect(this.ctx.destination)
    osc.start()
    gain.gain.exponentialRampToValueAtTime(0.0001, t0 + ms / 1000)
    osc.stop(t0 + ms / 1000 + 0.02)
  }
}

// Haptics
function vibrate(ms: number) {
  if (settings.haptics && 'vibrate' in navigator) {
    try { navigator.vibrate(ms) } catch {}
  }
}

// Canvas and rendering
const app = document.querySelector<HTMLDivElement>('#app')!

app.innerHTML = `
  <div class="game-root">
    <canvas id="game"></canvas>
    <div class="overlay">
      <div class="hud">
        <div class="score"><span id="score-bottom">0</span> : <span id="score-top">0</span></div>
        <div style="flex:1"></div>
        <button id="pauseBtn" class="button">Pause</button>
      </div>
      <div class="centered menu" id="menu">
        <h2 style="margin:6px 0 2px">Mobile Ping Pong</h2>
        <div class="chip">Optimized for 60/120Hz · Offline capable</div>
        <div class="row">
          <button id="playSingle" class="button primary">Play vs AI</button>
          <button id="playTwo" class="button">2 Players</button>
        </div>
        <div class="row">
          <div class="segmented" id="difficulty">
            <div class="seg" data-val="easy">Easy</div>
            <div class="seg" data-val="normal">Normal</div>
            <div class="seg" data-val="hard">Hard</div>
          </div>
        </div>
        <div class="row">
          <button id="settingsBtn" class="button">Settings</button>
        </div>
      </div>
      <div class="centered pause" id="pause">
        <h3>Paused</h3>
        <div class="row">
          <button id="resumeBtn" class="button primary">Resume</button>
          <button id="restartBtn" class="button">Restart</button>
          <button id="quitBtn" class="button danger">Quit</button>
        </div>
      </div>
      <div class="centered settings" id="settings">
        <h3>Settings</h3>
        <div class="row">
          <div class="segmented" id="theme">
            <div class="seg" data-val="classic">Classic</div>
            <div class="seg" data-val="neon">Neon</div>
            <div class="seg" data-val="dark">Dark</div>
          </div>
        </div>
        <div class="row">
          <div class="segmented" id="sound">
            <div class="seg" data-val="on">Sound On</div>
            <div class="seg" data-val="off">Sound Off</div>
          </div>
          <div class="segmented" id="haptics">
            <div class="seg" data-val="on">Haptics On</div>
            <div class="seg" data-val="off">Haptics Off</div>
          </div>
        </div>
        <div class="row">
          <div class="segmented" id="refresh">
            <div class="seg" data-val="high">High 120Hz</div>
            <div class="seg" data-val="normal">Normal 60Hz</div>
          </div>
          <div class="segmented" id="battery">
            <div class="seg" data-val="off">Full Speed</div>
            <div class="seg" data-val="on">Battery Saver</div>
          </div>
        </div>
        <div class="footer">
          <button id="settingsClose" class="button">Close</button>
        </div>
      </div>
      <div class="toast" id="toast"></div>
    </div>
  </div>
`

const canvas = document.getElementById('game') as HTMLCanvasElement
const ctx = canvas.getContext('2d')!

const scoreBottomEl = document.getElementById('score-bottom')!
const scoreTopEl = document.getElementById('score-top')!
const menuEl = document.getElementById('menu')!
const pauseEl = document.getElementById('pause')!
const settingsEl = document.getElementById('settings')!
const toastEl = document.getElementById('toast')!

const pauseBtn = document.getElementById('pauseBtn') as HTMLButtonElement
const resumeBtn = document.getElementById('resumeBtn') as HTMLButtonElement
const restartBtn = document.getElementById('restartBtn') as HTMLButtonElement
const quitBtn = document.getElementById('quitBtn') as HTMLButtonElement
const playSingleBtn = document.getElementById('playSingle') as HTMLButtonElement
const playTwoBtn = document.getElementById('playTwo') as HTMLButtonElement
const settingsBtn = document.getElementById('settingsBtn') as HTMLButtonElement
const settingsCloseBtn = document.getElementById('settingsClose') as HTMLButtonElement

const difficultySeg = document.getElementById('difficulty')!
const themeSeg = document.getElementById('theme')!
const soundSeg = document.getElementById('sound')!
const hapticsSeg = document.getElementById('haptics')!
const refreshSeg = document.getElementById('refresh')!
const batterySeg = document.getElementById('battery')!

let settings: Settings = loadSettings()
let stats: Stats = loadStats()

function setSeg(container: HTMLElement, value: string) {
  container.querySelectorAll('.seg').forEach(seg => {
    seg.classList.toggle('active', (seg as HTMLElement).dataset.val === value)
  })
}

function bindSegmented(container: HTMLElement, current: string, onChange: (v: string) => void) {
  setSeg(container, current)
  container.querySelectorAll('.seg').forEach(seg => {
    seg.addEventListener('click', () => {
      const v = (seg as HTMLElement).dataset.val || ''
      onChange(v)
      setSeg(container, v)
      saveSettings(settings)
    })
  })
}

bindSegmented(difficultySeg, settings.difficulty, v => settings.difficulty = v as Difficulty)
bindSegmented(themeSeg, settings.theme, v => applyTheme(v as Settings['theme']))
bindSegmented(soundSeg, settings.sound ? 'on' : 'off', v => settings.sound = v === 'on')
bindSegmented(hapticsSeg, settings.haptics ? 'on' : 'off', v => settings.haptics = v === 'on')
bindSegmented(refreshSeg, settings.highRefresh ? 'high' : 'normal', v => settings.highRefresh = v === 'high')
bindSegmented(batterySeg, settings.batterySaver ? 'on' : 'off', v => settings.batterySaver = v === 'on')

settingsBtn.addEventListener('click', () => showSettings(true))
settingsCloseBtn.addEventListener('click', () => { showSettings(false); saveSettings(settings) })

function showSettings(show: boolean) {
  settingsEl.classList.toggle('show', show)
  menuEl.classList.toggle('show', !show && state === 'menu')
}

function showMenu(show: boolean) { menuEl.classList.toggle('show', show) }
function showPause(show: boolean) { pauseEl.classList.toggle('show', show) }

function applyTheme(theme: Settings['theme']) {
  settings.theme = theme
  switch (theme) {
    case 'classic':
      document.documentElement.style.setProperty('--bg-0', '#0c0e12')
      document.documentElement.style.setProperty('--bg-1', '#10131a')
      document.documentElement.style.setProperty('--accent', '#50e3c2')
      document.documentElement.style.setProperty('--accent-2', '#8a63ff')
      break
    case 'neon':
      document.documentElement.style.setProperty('--bg-0', '#05060a')
      document.documentElement.style.setProperty('--bg-1', '#0b0d17')
      document.documentElement.style.setProperty('--accent', '#00ffe1')
      document.documentElement.style.setProperty('--accent-2', '#6b8cff')
      break
    case 'dark':
      document.documentElement.style.setProperty('--bg-0', '#0a0b10')
      document.documentElement.style.setProperty('--bg-1', '#0f111a')
      document.documentElement.style.setProperty('--accent', '#ffd166')
      document.documentElement.style.setProperty('--accent-2', '#06d6a0')
      break
  }
}
applyTheme(settings.theme)

// Game world (portrait-first, top vs bottom paddles)
let virtualHeight = 1000
let virtualWidth = 1000
let dpr = Math.max(1, Math.min(window.devicePixelRatio || 1, 3))

function resizeCanvas() {
  dpr = Math.max(1, Math.min(window.devicePixelRatio || 1, 3))
  const cssW = app.clientWidth
  const cssH = app.clientHeight
  canvas.width = Math.floor(cssW * dpr)
  canvas.height = Math.floor(cssH * dpr)
  canvas.style.width = cssW + 'px'
  canvas.style.height = cssH + 'px'
  // Maintain a fixed virtual height; width adapts to aspect
  virtualHeight = 1000
  virtualWidth = Math.max(600, Math.min(1400, Math.round(virtualHeight * (canvas.width / canvas.height))))
}

window.addEventListener('resize', resizeCanvas)
resizeCanvas()

// Entities
class Paddle {
  x = 0
  y = 0
  width = 220
  height = 22
  speed = 1800
  targetX = 0
  side: 'top' | 'bottom'

  constructor(side: 'top' | 'bottom') {
    this.side = side
  }

  reset() {
    this.width = clamp(virtualWidth * 0.22, 140, 340)
    this.height = clamp(virtualHeight * 0.022, 14, 28)
    this.y = this.side === 'bottom' ? virtualHeight - this.height * 2.5 : this.height * 1.5
    this.x = (virtualWidth - this.width) / 2
    this.targetX = this.x
  }

  update(dt: number) {
    const dx = this.targetX - this.x
    const max = this.speed * dt
    if (Math.abs(dx) <= max) this.x = this.targetX
    else this.x += Math.sign(dx) * max
    this.x = clamp(this.x, 0, virtualWidth - this.width)
  }

  draw(ctx: CanvasRenderingContext2D) {
    ctx.fillStyle = '#ffffff'
    const r = this.height / 2
    roundRect(ctx, this.x, this.y, this.width, this.height, r)
    ctx.fill()
  }
}

class Ball {
  x = 0
  y = 0
  r = 12
  vx = 0
  vy = 0
  speed = 520

  reset(serving: 'top' | 'bottom') {
    this.r = clamp(virtualHeight * 0.012, 8, 14)
    this.x = virtualWidth / 2
    this.y = virtualHeight / 2
    const angle = (Math.random() * 0.4 + 0.3) * Math.PI // 54° to 90° range
    const dir = serving === 'bottom' ? -1 : 1
    const sign = Math.random() < 0.5 ? -1 : 1
    this.vx = Math.cos(angle) * this.speed * sign
    this.vy = Math.sin(angle) * this.speed * dir
  }

  update(dt: number) {
    this.x += this.vx * dt
    this.y += this.vy * dt
  }

  draw(ctx: CanvasRenderingContext2D) {
    ctx.beginPath()
    ctx.arc(this.x, this.y, this.r, 0, Math.PI * 2)
    ctx.closePath()
    ctx.fillStyle = '#ffffff'
    ctx.fill()
  }
}

function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
  const rr = Math.min(r, w / 2, h / 2)
  ctx.beginPath()
  ctx.moveTo(x + rr, y)
  ctx.arcTo(x + w, y, x + w, y + h, rr)
  ctx.arcTo(x + w, y + h, x, y + h, rr)
  ctx.arcTo(x, y + h, x, y, rr)
  ctx.arcTo(x, y, x + w, y, rr)
  ctx.closePath()
}

// Game state
let bottomScore = 0
let topScore = 0
const WIN_SCORE = 11

const bottom = new Paddle('bottom')
const top = new Paddle('top')
const ball = new Ball()

let state: 'menu' | 'playing' | 'paused' = 'menu'
let serving: 'top' | 'bottom' = 'bottom'

const sound = new Sound(() => settings.sound)

function resetMatch() {
  bottomScore = 0
  topScore = 0
  bottom.reset()
  top.reset()
  ball.reset(serving)
  updateScoreUI()
}

function updateScoreUI() {
  scoreBottomEl.textContent = String(bottomScore)
  scoreTopEl.textContent = String(topScore)
}

function showToast(text: string, ms = 1200) {
  toastEl.textContent = text
  toastEl.classList.add('show')
  setTimeout(() => toastEl.classList.remove('show'), ms)
}

playSingleBtn.addEventListener('click', () => { settings.mode = 'single'; saveSettings(settings); startGame() })
playTwoBtn.addEventListener('click', () => { settings.mode = 'two'; saveSettings(settings); startGame() })

pauseBtn.addEventListener('click', () => {
  if (state === 'playing') { state = 'paused'; showPause(true) }
})
resumeBtn.addEventListener('click', () => { if (state === 'paused') { state = 'playing'; showPause(false) } })
restartBtn.addEventListener('click', () => { resetMatch(); state = 'playing'; showPause(false) })
quitBtn.addEventListener('click', () => { state = 'menu'; showPause(false); showMenu(true) })

function startGame() {
  stats.gamesPlayed += 1
  saveStats(stats)
  resetMatch()
  state = 'playing'
  menuEl.classList.remove('show')
  showPause(false)
}

// Input
let activePointers = new Map<number, { id: number, x: number, y: number }>()

function toVirtual(x: number, y: number) {
  // Convert CSS pixel coords to virtual coords
  const rect = canvas.getBoundingClientRect()
  const px = (x - rect.left) * (canvas.width / rect.width)
  const py = (y - rect.top) * (canvas.height / rect.height)
  const sx = virtualWidth / canvas.width
  const sy = virtualHeight / canvas.height
  return { x: px * sx, y: py * sy }
}

canvas.addEventListener('pointerdown', (e) => {
  sound.unlock()
  const p = toVirtual(e.clientX, e.clientY)
  activePointers.set(e.pointerId, { id: e.pointerId, x: p.x, y: p.y })
  handlePointer(p)
})
canvas.addEventListener('pointermove', (e) => {
  if (!activePointers.has(e.pointerId)) return
  const p = toVirtual(e.clientX, e.clientY)
  activePointers.set(e.pointerId, { id: e.pointerId, x: p.x, y: p.y })
  handlePointer(p)
})
canvas.addEventListener('pointerup', (e) => { activePointers.delete(e.pointerId) })
canvas.addEventListener('pointercancel', (e) => { activePointers.delete(e.pointerId) })

function handlePointer(p: { x: number, y: number }) {
  // bottom half controls bottom paddle; top half controls top paddle (for 2P)
  if (p.y >= virtualHeight * 0.5) {
    bottom.targetX = clamp(p.x - bottom.width / 2, 0, virtualWidth - bottom.width)
  } else if (settings.mode === 'two') {
    top.targetX = clamp(p.x - top.width / 2, 0, virtualWidth - top.width)
  }
}

// AI control
function aiUpdate() {
  if (settings.mode !== 'single') return
  const maxSpeed = settings.difficulty === 'easy' ? 900 : settings.difficulty === 'hard' ? 1600 : 1200
  top.speed = maxSpeed

  // Predict where ball will be when it reaches AI y
  const target = predictBallX(ball, top.y + top.height * 0.5, 2)
  const desired = clamp(target - top.width / 2, 0, virtualWidth - top.width)
  const smoothing = settings.difficulty === 'hard' ? 0.35 : settings.difficulty === 'normal' ? 0.28 : 0.18
  top.targetX = lerp(top.targetX, desired, smoothing)
}

function predictBallX(b: Ball, yLine: number, reflections: number) {
  // Simulate ball path vertically to estimate x at given y
  let x = b.x, y = b.y
  let vx = b.vx, vy = b.vy
  let loops = 0
  while (loops++ < 200) {
    if (vy === 0) break
    const t = (yLine - y) / vy
    if (t < 0) break
    let nx = x + vx * t
    // reflect off side walls
    const w = virtualWidth
    for (let i = 0; i < reflections; i++) {
      if (nx < b.r) { nx = b.r + (b.r - nx); vx = Math.abs(vx) }
      if (nx > w - b.r) { nx = (w - b.r) - (nx - (w - b.r)); vx = -Math.abs(vx) }
    }
    return nx
  }
  return b.x
}

// Physics & collisions
function collide() {
  // side walls
  if (ball.x - ball.r <= 0) { ball.x = ball.r; ball.vx = Math.abs(ball.vx); onBounce() }
  if (ball.x + ball.r >= virtualWidth) { ball.x = virtualWidth - ball.r; ball.vx = -Math.abs(ball.vx); onBounce() }

  // top paddle
  if (ball.vy < 0 && ball.y - ball.r <= top.y + top.height && ball.y > top.y) {
    if (ball.x + ball.r >= top.x && ball.x - ball.r <= top.x + top.width) {
      ball.y = top.y + top.height + ball.r
      reflectFromPaddle(top)
      onBounce(true)
    }
  }
  // bottom paddle
  if (ball.vy > 0 && ball.y + ball.r >= bottom.y && ball.y < bottom.y + bottom.height) {
    if (ball.x + ball.r >= bottom.x && ball.x - ball.r <= bottom.x + bottom.width) {
      ball.y = bottom.y - ball.r
      reflectFromPaddle(bottom)
      onBounce(true)
    }
  }

  // scoring
  if (ball.y + ball.r < 0) {
    // bottom scores
    bottomScore += 1
    serving = 'top'
    onScore(true)
    ball.reset(serving)
    updateScoreUI()
    if (bottomScore >= WIN_SCORE) endGame(true)
  } else if (ball.y - ball.r > virtualHeight) {
    // top scores
    topScore += 1
    serving = 'bottom'
    onScore(false)
    ball.reset(serving)
    updateScoreUI()
    if (topScore >= WIN_SCORE) endGame(false)
  }
}

function reflectFromPaddle(p: Paddle) {
  // hit factor based on where the ball hits the paddle
  const hit = ((ball.x - p.x) / p.width) * 2 - 1 // -1..1
  const maxAngle = Math.PI * 0.35 // ~63 deg
  const angle = hit * maxAngle
  const dir = p.side === 'bottom' ? -1 : 1
  const speedInc = 1.04
  const newSpeed = clamp(Math.hypot(ball.vx, ball.vy) * speedInc, 400, settings.highRefresh ? 2200 : 1700)
  ball.vx = Math.sin(angle) * newSpeed
  ball.vy = Math.cos(angle) * newSpeed * dir
}

let lastBounceAt = 0
function onBounce(paddle = false) {
  const now = performance.now()
  if (now - lastBounceAt > 30) {
    if (paddle) sound.beep(880, 30, 0.02); else sound.beep(600, 25, 0.015)
    vibrate(8)
    lastBounceAt = now
  }
}

function onScore(us: boolean) {
  sound.beep(us ? 440 : 220, 120, 0.04)
  vibrate(35)
  showToast(us ? 'You scored!' : 'Opponent scored!')
}

function endGame(won: boolean) {
  if (won) stats.gamesWon += 1
  const margin = Math.abs(bottomScore - topScore)
  if (margin > stats.bestMargin) stats.bestMargin = margin
  saveStats(stats)
  showToast(won ? 'You win!' : 'You lose!')
  setScene('menu')
}

// Render
function clear() {
  ctx.save()
  ctx.scale(dpr, dpr)
  ctx.clearRect(0, 0, canvas.width / dpr, canvas.height / dpr)
  ctx.restore()
}

function drawCourt() {
  ctx.save()
  const scaleX = canvas.width / virtualWidth
  const scaleY = canvas.height / virtualHeight
  ctx.scale(scaleX, scaleY)

  // middle line
  ctx.strokeStyle = 'rgba(255,255,255,0.2)'
  ctx.lineWidth = 4
  ctx.setLineDash([18, 16])
  ctx.beginPath()
  ctx.moveTo(virtualWidth / 2, 0)
  ctx.lineTo(virtualWidth / 2, virtualHeight)
  ctx.stroke()

  // glow accents
  ctx.setLineDash([])
  ctx.lineWidth = 2
  ctx.strokeStyle = 'rgba(80, 227, 194, 0.35)'
  ctx.strokeRect(6, 6, virtualWidth - 12, virtualHeight - 12)

  // entities
  ctx.fillStyle = '#fff'
  bottom.draw(ctx)
  top.draw(ctx)
  ball.draw(ctx)

  ctx.restore()
}

// Main loop
let accumulator = 0
let last = performance.now()
const FIXED_DT = 1 / 120
let frameBudgetMs = 1000 / 120

function updateFrameBudget() {
  const base = settings.highRefresh ? 120 : 60
  const saver = settings.batterySaver ? -30 : 0
  const target = clamp(base + saver, 30, 120)
  frameBudgetMs = 1000 / target
}
updateFrameBudget()

function step(dt: number) {
  aiUpdate()
  bottom.update(dt)
  top.update(dt)
  ball.update(dt)
  collide()
}

function loop(now: number) {
  const delta = Math.min(0.25, (now - last) / 1000)
  last = now

  if (state === 'playing') {
    accumulator += delta
    const budget = frameBudgetMs / 1000
    while (accumulator >= FIXED_DT && accumulator >= budget - 1e-4) {
      step(FIXED_DT)
      accumulator -= FIXED_DT
    }
  } else {
    accumulator = 0
  }

  clear()
  drawCourt()

  requestAnimationFrame(loop)
}
requestAnimationFrame(loop)

// Init UI state
function setScene(newState: typeof state) {
  state = newState
  showMenu(state === 'menu')
  showPause(state === 'paused')
}
setScene('menu');

// Adjust on settings changes that affect perf
const perfSegments: HTMLElement[] = [batterySeg as HTMLElement, refreshSeg as HTMLElement]
perfSegments.forEach((seg: HTMLElement) => seg.addEventListener('click', () => {
  updateFrameBudget()
}))

// Accessibility: keyboard support for testing on desktop
window.addEventListener('keydown', (e) => {
  if (e.key === ' ') {
    if (state === 'menu') startGame()
    else if (state === 'playing') { state = 'paused'; showPause(true) }
    else if (state === 'paused') { state = 'playing'; showPause(false) }
  }
  if (e.key === 'ArrowLeft') bottom.targetX = clamp(bottom.targetX - 60, 0, virtualWidth - bottom.width)
  if (e.key === 'ArrowRight') bottom.targetX = clamp(bottom.targetX + 60, 0, virtualWidth - bottom.width)
})
