import {
  Activity, ArrowDown, ArrowRight, ArrowUpRight, BrainCircuit,
  Database, Eye, Fingerprint, LockKeyhole, Network, Radar, ScanSearch,
  Server, ShieldCheck, Wifi,
} from 'lucide-react'
import './LandingPage.css'
import NetworkBackdrop from './NetworkBackdrop.jsx'

function BrandMark() {
  return (
    <svg className="lp-mark" viewBox="0 0 44 48" fill="none" aria-hidden="true">
      <path d="M22 2.5 40 9v13c0 11-6.7 18.5-18 23.5C10.7 40.5 4 33 4 22V9l18-6.5Z" stroke="currentColor" strokeWidth="2" />
      <path d="M8 23h24m-7-7 7 7-7 7" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

function Brand({ compact = false }) {
  return (
    <a className={'lp-brand' + (compact ? ' compact' : '')} href="#top" aria-label="TrustWall beranda">
      <BrandMark />
      <span>TrustWall<small>NETWORK SECURITY</small></span>
    </a>
  )
}

const capabilities = [
  { icon: Activity, title: 'Network monitoring', text: 'Lihat event jaringan yang diterima dan disimpan oleh sistem' },
  { icon: Radar, title: 'Security alerts', text: 'Tinjau alert Suricata beserta tingkat severity dan informasi sumbernya' },
  { icon: ScanSearch, title: 'Event investigation', text: 'Cari event berdasarkan alamat IP, jenis, dan sumber data' },
  { icon: Wifi, title: 'Sensor visibility', text: 'Periksa sensor yang pernah mengirimkan event dan waktu terakhir terlihat' },
  { icon: LockKeyhole, title: 'Role-based access', text: 'Batasi tampilan dan akses sesuai peran akun pengguna' },
  { icon: Database, title: 'Centralized records', text: 'Simpan event dalam satu basis data untuk kebutuhan pemantauan' },
]

const stages = [
  { n: '01', icon: Eye, title: 'Observe', desc: 'Sensor mengamati lalu mengumpulkan aktivitas jaringan' },
  { n: '02', icon: Network, title: 'Send', desc: 'Collector mengirim event ke endpoint TrustWall API' },
  { n: '03', icon: Database, title: 'Validate', desc: 'API memvalidasi batch, menangani duplikasi, lalu menyimpan data' },
  { n: '04', icon: ScanSearch, title: 'Review', desc: 'Dashboard menyajikan event dan alert untuk ditinjau operator' },
]

export function LandingPage() {
  return (
    <div className="lp-page" id="top">
      <NetworkBackdrop />
      <header className="lp-header">
        <Brand />
        <nav className="lp-nav" aria-label="Navigasi utama">
          <a href="#capabilities">Kemampuan</a>
          <a href="#workflow">Alur sistem</a>
          <a href="#about">Tentang</a>
          <a href="#contact">Kontak</a>
        </nav>
        <div className="lp-header-actions">
          <a className="lp-header-demo" href="#demo">Akses demo</a>
          <a className="lp-header-login" href="#login">Masuk <ArrowUpRight size={15} /></a>
        </div>
      </header>

      <main>
        <section className="lp-hero">
          <div className="lp-hero-copy">
            <div className="lp-kicker"><span /> PLATFORM PEMANTAUAN KEAMANAN JARINGAN</div>
            <h1>Kenali aktivitas jaringan <em>Pahami apa yang terjadi</em></h1>
            <p>TrustWall mengumpulkan dan menyajikan event jaringan dalam satu tempat Administrator dapat meninjau aktivitas, memeriksa alert, dan memahami kondisi sensor melalui dashboard</p>
            <div className="lp-actions">
              <a className="lp-primary" href="#login">Masuk ke dashboard <ArrowRight size={17} /></a>
              <a className="lp-secondary" href="#demo">Coba demo <ArrowUpRight size={15} /></a>
              <a className="lp-secondary" href="#workflow">Lihat cara kerja <ArrowDown size={16} /></a>
            </div>
            <div className="lp-note"><ShieldCheck size={16} /> Pemantauan pasif tanpa pemblokiran otomatis</div>
          </div>

          <div className="lp-hero-visual" aria-label="Ilustrasi alur pemantauan jaringan">
            <div className="lp-visual-heading">
              <span>TRUSTWALL / NETWORK VIEW</span>
              <span className="lp-visual-status"><i /> SYSTEM OVERVIEW</span>
            </div>
            <div className="lp-network">
              <div className="lp-node lp-node-source"><Server size={22}/><strong>Network sensors</strong><small>Event collection</small></div>
              <div className="lp-connector"><span /></div>
              <div className="lp-node lp-node-core"><BrandMark/><strong>TrustWall API</strong><small>Validate & store</small></div>
              <div className="lp-connector"><span /></div>
              <div className="lp-node lp-node-target"><Database size={22}/><strong>Event database</strong><small>Central records</small></div>
            </div>
            <div className="lp-visual-foot">
              <span><i className="lp-dot-green"/> Authenticated ingestion</span>
              <span><i className="lp-dot-muted"/> Dashboard review</span>
            </div>
          </div>
        </section>

        <section className="lp-proofline" aria-label="Komponen utama">
          <span>BUILT AROUND ACTUAL SYSTEM FUNCTIONS</span>
          <div><Server size={15}/> Sensor collection</div>
          <div><Database size={15}/> Event storage</div>
          <div><ShieldCheck size={15}/> Access control</div>
          <div><Activity size={15}/> Monitoring</div>
        </section>

        <section className="lp-section" id="capabilities">
          <div className="lp-section-intro">
            <span className="lp-section-index">01 / CAPABILITIES</span>
            <h2>Informasi yang dibutuhkan untuk meninjau jaringan</h2>
            <p>Setiap bagian memiliki fungsi yang jelas TrustWall menyajikan data yang diterima sistem, bukan status yang dibuat untuk memenuhi tampilan</p>
          </div>
          <div className="lp-capability-grid">
            {capabilities.map(({ icon: Icon, title, text }, i) => (
              <article className="lp-capability" key={title}>
                <span className="lp-capability-number">0{i + 1}</span>
                <Icon size={21} strokeWidth={1.7}/>
                <h3>{title}</h3>
                <p>{text}</p>
              </article>
            ))}
          </div>
        </section>

        <section className="lp-workflow-section" id="workflow">
          <div className="lp-section lp-workflow-inner">
            <div className="lp-section-intro">
              <span className="lp-section-index">02 / SYSTEM FLOW</span>
              <h2>Alur data, dari sensor ke dashboard</h2>
              <p>Alur ini mengikuti proses ingestion yang digunakan TrustWall saat menerima batch event</p>
            </div>
            <div className="lp-stages">
              {stages.map(({ n, icon: Icon, title, desc }) => (
                <article className="lp-stage" key={n}>
                  <span className="lp-stage-number">{n}</span>
                  <div className="lp-stage-icon"><Icon size={21}/></div>
                  <h3>{title}</h3>
                  <p>{desc}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section className="lp-about lp-section" id="about">
          <div>
            <span className="lp-section-index">03 / OPERATING PRINCIPLE</span>
            <h2>Visibilitas sebelum tindakan</h2>
          </div>
          <div className="lp-about-copy">
            <p>TrustWall membantu operator melihat dan meninjau aktivitas jaringan berdasarkan event yang diterima Keputusan tindak lanjut tetap berada pada administrator</p>
            <div className="lp-principles">
              <span><ShieldCheck size={17}/> Data dari sumber yang tercatat</span>
              <span><LockKeyhole size={17}/> Akses sesuai peran</span>
              <span><Fingerprint size={17}/> Jejak event tersimpan</span>
            </div>
          </div>
        </section>

        <section className="lp-cta" id="contact">
          <div>
            <span className="lp-section-index">TRUSTWALL / NETWORK SECURITY</span>
            <h2>Mulai dari data yang terlihat</h2>
            <p>Masuk untuk meninjau event dan kondisi sistem yang tersedia</p>
          </div>
          <div className="lp-contact-actions">
            <a className="lp-primary" href="https://wa.me/6285785245953" target="_blank" rel="noreferrer">WhatsApp <ArrowUpRight size={16}/></a>
            <a className="lp-secondary" href="mailto:arsyadh450@gmail.com">Email <ArrowUpRight size={16}/></a>
          </div>
        </section>
      </main>

      <footer className="lp-footer">
        <Brand compact />
        <span>© 2026 TrustWall | Network Security Platform</span>
        <span>Passive monitoring</span>
      </footer>
    </div>
  )
}

export function DemoPage() {
  return (
    <main className="lp-demo">
      <NetworkBackdrop />
      <Brand />
      <div className="lp-demo-content">
        <span className="lp-section-index">TRUSTWALL / DEMO</span>
        <h1>Pratinjau platform</h1>
        <p>Halaman demo ini menjelaskan modul yang tersedia Data di sini bukan hasil pemantauan jaringan secara langsung</p>
        <div className="lp-demo-list">
          <div><Activity/><span><strong>Event monitoring</strong><small>Daftar aktivitas jaringan yang diterima</small></span></div>
          <div><Radar/><span><strong>Security alerts</strong><small>Alert yang diterima dari Suricata</small></span></div>
          <div><BrainCircuit/><span><strong>Analisis lanjutan</strong><small>Komponen AI ditampilkan setelah worker tersedia dan terhubung</small></span></div>
        </div>
        <div className="lp-demo-actions">
          <a className="lp-primary" href="#login">Masuk ke TrustWall <ArrowRight size={17}/></a>
          <a className="lp-secondary" href="https://wa.me/6285785245953" target="_blank" rel="noreferrer">Hubungi pengelola <ArrowUpRight size={15}/></a>
        </div>
        <section className="lp-demo-credentials" aria-label="Kredensial akun demo">
          <div>
            <span>USERNAME</span>
            <strong>userkartika</strong>
          </div>
          <div>
            <span>PASSWORD</span>
            <strong>kartika12345</strong>
          </div>
          <p>Demo publik hanya menyediakan akses Viewer dengan data simulasi Tidak ada akun demo IT Security Akses administrator dan pemantauan LIVE hanya tersedia untuk penggunaan internal</p>
        </section>
        <a className="lp-demo-back" href="/">Kembali ke beranda</a>
      </div>
    </main>
  )
}
