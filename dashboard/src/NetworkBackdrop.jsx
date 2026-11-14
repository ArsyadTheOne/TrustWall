import { memo } from 'react'

function NetworkBackdrop() {
  return (
    <div className="network-backdrop" aria-hidden="true">
      <div className="network-backdrop-grid" />
      <div className="network-backdrop-glow network-backdrop-glow-left" />
      <div className="network-backdrop-glow network-backdrop-glow-right" />
      <svg className="network-backdrop-lines" viewBox="0 0 1440 900" preserveAspectRatio="none">
        <g className="network-lines">
          <path d="M0 205H145L235 295H365L455 385" />
          <path d="M0 610H125L220 515H350L445 420" />
          <path d="M0 790H185L275 700H390" />
          <path d="M1440 165H1290L1195 260H1080L985 355" />
          <path d="M1440 675H1305L1205 575H1090L995 480" />
          <path d="M1440 815H1260L1170 725H1050" />
          <path d="M145 0V105L235 195" />
          <path d="M1290 0V105L1195 200" />
        </g>
        <g className="network-nodes">
          <circle cx="145" cy="205" r="3" /><circle cx="235" cy="295" r="4" />
          <circle cx="365" cy="295" r="3" /><circle cx="125" cy="610" r="3" />
          <circle cx="220" cy="515" r="4" /><circle cx="350" cy="515" r="3" />
          <circle cx="275" cy="700" r="3" /><circle cx="1290" cy="165" r="3" />
          <circle cx="1195" cy="260" r="4" /><circle cx="1080" cy="260" r="3" />
          <circle cx="1305" cy="675" r="3" /><circle cx="1205" cy="575" r="4" />
          <circle cx="1090" cy="575" r="3" /><circle cx="1170" cy="725" r="3" />
          <circle cx="145" cy="105" r="3" /><circle cx="1290" cy="105" r="3" />
        </g>
        <g className="network-pulses">
          <circle cx="455" cy="385" r="7" /><circle cx="985" cy="355" r="7" />
          <circle cx="445" cy="420" r="5" /><circle cx="995" cy="480" r="5" />
        </g>
      </svg>
      <div className="network-backdrop-scan" />
    </div>
  )
}

export default memo(NetworkBackdrop)
