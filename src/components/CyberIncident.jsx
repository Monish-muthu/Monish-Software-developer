import { useEffect, useRef } from 'react';

const COLORS = {
  safe: '#00FF66',
  safeDim: 'rgba(0, 255, 102, 0.3)',
  threat: '#FF3333',
  threatDim: 'rgba(255, 51, 51, 0.3)',
  warning: '#FF6600',
  warningDim: 'rgba(255, 102, 0, 0.3)',
  data: '#00CCFF',
  dataDim: 'rgba(0, 204, 255, 0.3)',
  alert: '#FFD700',
  text: 'rgba(255, 255, 255, 0.6)',
  textBright: 'rgba(255, 255, 255, 0.9)',
  line: 'rgba(0, 255, 102, 0.12)',
  lineThreat: 'rgba(255, 51, 51, 0.4)',
};

const PHASES = {
  MONITORING: 0,
  DETECTION: 1,
  LATERAL: 2,
  EXFIL: 3,
  RESPONSE: 4,
  RECOVERY: 5,
};

const PHASE_DURATIONS = {
  [PHASES.MONITORING]: 12000,
  [PHASES.DETECTION]: 5000,
  [PHASES.LATERAL]: 10000,
  [PHASES.EXFIL]: 8000,
  [PHASES.RESPONSE]: 5000,
  [PHASES.RECOVERY]: 5000,
};

const LOGS = [
  { phase: PHASES.MONITORING, texts: [
    '[SYS] ALL SYSTEMS NOMINAL',
    '[NET] Traffic flow: 1.2 Gbps',
    '[FW]  Last intrusion attempt blocked: 192.168.1.45',
    '[IDS] Signature database updated v4.8.2',
    '[SYS] Uptime: 127d 14h 32m',
    '[AUTH] 24 active sessions',
  ]},
  { phase: PHASES.DETECTION, texts: [
    '[!] ANOMALY DETECTED — Pattern mismatch on port 443',
    '[IDS] Suspicious payload detected — SHA: 7f3a...9c2e',
    '[FW]  Blocking 185.220.101.34 — TOR exit node',
    '[!] LATERAL MOVEMENT DETECTED',
    '[SYS] Alert level: ELEVATED',
  ]},
  { phase: PHASES.LATERAL, texts: [
    '[!] BREACH — Unauthorized access to 10.0.0.15',
    '[MAL] Malware signature: Emotet variant',
    '[!] Credential dumping detected on DC-01',
    '[NET] Unusual SMB traffic — 10.0.0.0/24',
    '[!] Privilege escalation attempt — SID S-1-5-21',
    '[FW]  C2 communication detected — 45.33.32.156',
  ]},
  { phase: PHASES.EXFIL, texts: [
    '[!] DATA EXFILTRATION — 2.4 GB transferred outbound',
    '[NET] Encrypted tunnel to 198.51.100.23',
    '[!] Database dump detected — users.db',
    '[DNS] Query: upload.evil-c2[.]com',
    '[!] Data classification: CONFIDENTIAL',
  ]},
  { phase: PHASES.RESPONSE, texts: [
    '[SOC] Incident response initiated — IR-2024-0847',
    '[FW]  Quarantine zone activated — 10.0.0.0/26',
    '[EDR] Process kill: cmd.exe PID 4472',
    '[SOC] Isolating compromised endpoints...',
    '[FW]  Outbound traffic restricted to essential',
  ]},
  { phase: PHASES.RECOVERY, texts: [
    '[SYS] Threat neutralized — malware removed',
    '[SOC] Forensic snapshot captured',
    '[SYS] Restoring from backup 2024-08-10',
    '[FW]  Rules updated — 47 new signatures',
    '[SYS] ALL SYSTEMS NOMINAL',
  ]},
];

function createNetwork(w, h) {
  const nodes = [];
  const nodeCount = Math.max(10, Math.min(18, Math.floor((w * h) / 80000)));
  const margin = 80;

  const roles = ['server', 'endpoint', 'router', 'firewall', 'database'];
  for (let i = 0; i < nodeCount; i++) {
    let x, y, valid;
    let attempts = 0;
    do {
      x = margin + Math.random() * (w - margin * 2);
      y = margin + Math.random() * (h - margin * 2);
      valid = nodes.every(n => Math.hypot(n.x - x, n.y - y) > 80);
      attempts++;
    } while (!valid && attempts < 100);

    nodes.push({
      x, y,
      role: roles[i % roles.length],
      compromised: false,
      quarantined: false,
      radius: 4 + Math.random() * 3,
      pulsePhase: Math.random() * Math.PI * 2,
    });
  }

  const edges = [];
  for (let i = 0; i < nodes.length; i++) {
    const dists = nodes
      .map((n, j) => ({ j, d: Math.hypot(n.x - nodes[i].x, n.y - nodes[i].y) }))
      .filter(d => d.j !== i)
      .sort((a, b) => a.d - b.d);
    const connectCount = 2 + Math.floor(Math.random() * 2);
    for (let k = 0; k < connectCount && k < dists.length; k++) {
      const j = dists[k].j;
      if (!edges.some(e => (e[0] === i && e[1] === j) || (e[0] === j && e[1] === i))) {
        edges.push([i, j]);
      }
    }
  }

  return { nodes, edges };
}

function interpolate(a, b, t) {
  return a + (b - a) * Math.min(1, Math.max(0, t));
}

function lerpColor(c1, c2, t) {
  t = Math.min(1, Math.max(0, t));
  const r = Math.round(interpolate(parseInt(c1.slice(1, 3), 16), parseInt(c2.slice(1, 3), 16), t));
  const g = Math.round(interpolate(parseInt(c1.slice(3, 5), 16), parseInt(c2.slice(3, 5), 16), t));
  const b = Math.round(interpolate(parseInt(c1.slice(5, 7), 16), parseInt(c2.slice(5, 7), 16), t));
  return `rgb(${r},${g},${b})`;
}

const CyberIncident = () => {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    const ctx = canvas.getContext('2d');
    let w, h;
    let network;
    let animId;
    let phase = PHASES.MONITORING;
    let phaseStart = performance.now();
    let frame = 0;
    let logLines = [];
    let lastLogTime = 0;

    const traffic = [];
    const dataParticles = [];
    let attackerNode = null;
    let attackPath = [];
    let attackProgress = 0;
    let infectionRadius = 0;
    let quarantineNodes = new Set();
    let scanLineY = 0;

    const resize = () => {
      w = window.innerWidth;
      h = window.innerHeight;
      canvas.width = w;
      canvas.height = h;
      network = createNetwork(w, h);
      attackerNode = null;
      attackPath = [];
      attackProgress = 0;
      infectionRadius = 0;
      quarantineNodes.clear();
      traffic.length = 0;
      dataParticles.length = 0;
      logLines = [];
      scanLineY = 0;
    };

    resize();
    window.addEventListener('resize', resize);

    function spawnTraffic() {
      if (traffic.length > 30) return;
      if (Math.random() > 0.15) return;
      const e = network.edges[Math.floor(Math.random() * network.edges.length)];
      if (!e) return;
      const forward = Math.random() > 0.5;
      traffic.push({
        from: forward ? e[0] : e[1],
        to: forward ? e[1] : e[0],
        t: 0,
        speed: 0.005 + Math.random() * 0.01,
        threat: phase >= PHASES.LATERAL && Math.random() > 0.5,
      });
    }

    function spawnDataParticle() {
      if (dataParticles.length > 20) return;
      const servers = network.nodes.filter(n => n.role === 'server' || n.role === 'database');
      const s = servers[Math.floor(Math.random() * servers.length)];
      if (!s || !s.compromised) return;
      const angle = Math.random() * Math.PI * 2;
      dataParticles.push({
        x: s.x,
        y: s.y,
        vx: Math.cos(angle) * (0.5 + Math.random()),
        vy: Math.sin(angle) * (0.5 + Math.random()),
        life: 1,
        size: 2 + Math.random() * 2,
      });
    }

    function addLog(text) {
      const now = performance.now();
      if (now - lastLogTime < 800) return;
      lastLogTime = now;
      logLines.unshift({ text, time: now, opacity: 1 });
      if (logLines.length > 6) logLines.pop();
    }

    function initAttack() {
      const edge = network.nodes
        .map((n, i) => ({ i, d: Math.hypot(n.x - 0, n.y - h / 2) }))
        .sort((a, b) => a.d - b.d);
      attackerNode = { ...network.nodes[edge[0].i] };
      attackerNode.radius = 5;
      attackPath = [edge[0].i];
    }

    function propagateInfection() {
      const lastInfected = attackPath[attackPath.length - 1];
      const neighbors = network.edges
        .filter(e => e.includes(lastInfected))
        .map(e => e[0] === lastInfected ? e[1] : e[0])
        .filter(j => !network.nodes[j].compromised);

      if (neighbors.length > 0) {
        const next = neighbors[Math.floor(Math.random() * neighbors.length)];
        network.nodes[next].compromised = true;
        attackPath.push(next);
      }
    }

    function activateQuarantine() {
      network.nodes.forEach((n, i) => {
        if (n.compromised) {
          network.edges.forEach(e => {
            if (e.includes(i)) {
              const other = e[0] === i ? e[1] : e[0];
              quarantineNodes.add(other);
            }
          });
        }
      });
    }

    function drawEdges() {
      network.edges.forEach(([i, j]) => {
        const a = network.nodes[i];
        const b = network.nodes[j];
        const bothCompromised = a.compromised && b.compromised;
        const oneCompromised = a.compromised || b.compromised;

        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);

        if (bothCompromised && phase >= PHASES.LATERAL) {
          ctx.strokeStyle = COLORS.lineThreat;
        } else if (oneCompromised && phase >= PHASES.DETECTION) {
          ctx.strokeStyle = 'rgba(255, 102, 0, 0.2)';
        } else if (quarantineNodes.has(i) || quarantineNodes.has(j)) {
          ctx.strokeStyle = COLORS.warningDim;
        } else {
          ctx.strokeStyle = COLORS.line;
        }
        ctx.lineWidth = 0.8;
        ctx.stroke();
      });
    }

    function drawNodes(time) {
      network.nodes.forEach((n, i) => {
        const pulse = Math.sin(time * 0.002 + n.pulsePhase) * 0.3 + 0.7;

        if (quarantineNodes.has(i) && phase >= PHASES.RESPONSE) {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius + 8, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(255, 102, 0, ${0.3 * pulse})`;
          ctx.lineWidth = 1.5;
          ctx.setLineDash([3, 3]);
          ctx.stroke();
          ctx.setLineDash([]);
        }

        if (n.compromised && phase >= PHASES.LATERAL) {
          const glow = Math.sin(time * 0.005 + i) * 0.2 + 0.5;
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius + 6, 0, Math.PI * 2);
          ctx.fillStyle = `rgba(255, 51, 51, ${glow * 0.3})`;
          ctx.fill();
        }

        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);

        if (n.compromised && phase >= PHASES.LATERAL) {
          ctx.fillStyle = COLORS.threat;
        } else if (quarantineNodes.has(i) && phase >= PHASES.RESPONSE) {
          ctx.fillStyle = COLORS.warning;
        } else {
          ctx.fillStyle = COLORS.safe;
        }
        ctx.fill();

        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius + 2, 0, Math.PI * 2);
        ctx.strokeStyle = n.compromised ? COLORS.threatDim : COLORS.safeDim;
        ctx.lineWidth = 0.5;
        ctx.stroke();
      });
    }

    function drawTraffic() {
      for (let i = traffic.length - 1; i >= 0; i--) {
        const t = traffic[i];
        t.t += t.speed;
        if (t.t >= 1) {
          traffic.splice(i, 1);
          continue;
        }
        const from = network.nodes[t.from];
        const to = network.nodes[t.to];
        const x = interpolate(from.x, to.x, t.t);
        const y = interpolate(from.y, to.y, t.t);

        ctx.beginPath();
        ctx.arc(x, y, 2, 0, Math.PI * 2);
        ctx.fillStyle = t.threat ? COLORS.threat : COLORS.safe;
        ctx.globalAlpha = t.threat ? 0.8 : 0.6;
        ctx.fill();
        ctx.globalAlpha = 1;
      }
    }

    function drawAttacker(time) {
      if (!attackerNode || phase < PHASES.LATERAL) return;

      const pulse = Math.sin(time * 0.008) * 3 + 8;
      ctx.beginPath();
      ctx.arc(attackerNode.x, attackerNode.y, pulse, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(255, 51, 51, ${0.4 + Math.sin(time * 0.006) * 0.2})`;
      ctx.lineWidth = 2;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(attackerNode.x, attackerNode.y, 7, 0, Math.PI * 2);
      ctx.fillStyle = COLORS.threat;
      ctx.fill();

      ctx.fillStyle = '#fff';
      ctx.font = 'bold 8px "Share Tech Mono", monospace';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('!', attackerNode.x, attackerNode.y);
    }

    function drawDataExfil(time) {
      if (phase < PHASES.EXFIL) return;
      for (let i = dataParticles.length - 1; i >= 0; i--) {
        const p = dataParticles[i];
        p.x += p.vx;
        p.y += p.vy;
        p.life -= 0.008;
        if (p.life <= 0 || p.x < -20 || p.x > w + 20 || p.y < -20 || p.y > h + 20) {
          dataParticles.splice(i, 1);
          continue;
        }
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.size, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(0, 204, 255, ${p.life * 0.7})`;
        ctx.fill();

        ctx.beginPath();
        ctx.arc(p.x, p.y, p.size + 3, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(0, 204, 255, ${p.life * 0.3})`;
        ctx.lineWidth = 0.5;
        ctx.stroke();
      }
    }

    function drawScanLine(time) {
      scanLineY += 0.5;
      if (scanLineY > h) scanLineY = 0;

      const gradient = ctx.createLinearGradient(0, scanLineY - 20, 0, scanLineY + 20);
      gradient.addColorStop(0, 'rgba(0, 255, 102, 0)');
      gradient.addColorStop(0.5, 'rgba(0, 255, 102, 0.04)');
      gradient.addColorStop(1, 'rgba(0, 255, 102, 0)');
      ctx.fillStyle = gradient;
      ctx.fillRect(0, scanLineY - 20, w, 40);
    }

    function drawInfectionRadius(time) {
      if (phase < PHASES.LATERAL || attackPath.length === 0) return;
      const lastIdx = attackPath[attackPath.length - 1];
      const n = network.nodes[lastIdx];

      infectionRadius += 0.3;
      if (infectionRadius > 150) infectionRadius = 30;

      ctx.beginPath();
      ctx.arc(n.x, n.y, infectionRadius, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(255, 51, 51, ${0.15 * (1 - infectionRadius / 150)})`;
      ctx.lineWidth = 1;
      ctx.stroke();
    }

    function drawQuarantine(time) {
      if (phase < PHASES.RESPONSE) return;
      quarantineNodes.forEach(idx => {
        const n = network.nodes[idx];
        const pulse = Math.sin(time * 0.004 + idx) * 0.2 + 0.5;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius + 14, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(255, 102, 0, ${pulse * 0.3})`;
        ctx.lineWidth = 1.5;
        ctx.setLineDash([4, 4]);
        ctx.stroke();
        ctx.setLineDash([]);
      });
    }

    function drawHUD(time) {
      const phaseLabels = {
        [PHASES.MONITORING]: 'MONITORING',
        [PHASES.DETECTION]: 'THREAT DETECTED',
        [PHASES.LATERAL]: 'ACTIVE BREACH',
        [PHASES.EXFIL]: 'DATA EXFILTRATION',
        [PHASES.RESPONSE]: 'INCIDENT RESPONSE',
        [PHASES.RECOVERY]: 'RECOVERING',
      };

      ctx.font = '11px "Share Tech Mono", monospace';

      const statusColor = phase >= PHASES.LATERAL && phase <= PHASES.EXFIL
        ? COLORS.threat
        : phase === PHASES.RESPONSE
          ? COLORS.warning
          : COLORS.safe;

      ctx.fillStyle = statusColor;
      ctx.globalAlpha = 0.7 + Math.sin(time * 0.003) * 0.2;
      ctx.textAlign = 'right';
      ctx.fillText(`[ ${phaseLabels[phase]} ]`, w - 20, 30);
      ctx.globalAlpha = 1;

      ctx.fillStyle = COLORS.text;
      ctx.textAlign = 'left';
      const compromised = network.nodes.filter(n => n.compromised).length;
      ctx.fillText(`NODES: ${network.nodes.length}  COMPROMISED: ${compromised}`, 20, 30);

      const now = new Date();
      const ts = now.toISOString().replace('T', ' ').slice(0, 19);
      ctx.fillStyle = COLORS.text;
      ctx.textAlign = 'right';
      ctx.fillText(ts, w - 20, h - 20);

      ctx.textAlign = 'left';

      const currentPhaseLogs = LOGS.find(l => l.phase === phase);
      if (currentPhaseLogs) {
        const rnd = Math.floor(Math.random() * currentPhaseLogs.texts.length);
        addLog(currentPhaseLogs.texts[rnd]);
      }

      const logStartY = 55;
      logLines.forEach((line, i) => {
        const age = (performance.now() - line.time) / 1000;
        const alpha = Math.max(0, 1 - age / 8);
        ctx.fillStyle = line.text.startsWith('[!]')
          ? `rgba(255, 51, 51, ${alpha * 0.6})`
          : `rgba(0, 255, 102, ${alpha * 0.4})`;
        ctx.fillText(line.text, 20, logStartY + i * 16);
      });

      const barWidth = 120;
      const barX = 20;
      const barY = h - 40;
      ctx.fillStyle = 'rgba(0, 0, 0, 0.4)';
      ctx.fillRect(barX, barY, barWidth, 6);

      const threatLevel = phase === PHASES.LATERAL ? 0.7 :
        phase === PHASES.EXFIL ? 1.0 :
          phase === PHASES.RESPONSE ? 0.5 :
            phase === PHASES.RECOVERY ? 0.2 : 0.05;

      const fill = threatLevel * barWidth;
      const barColor = threatLevel > 0.7 ? COLORS.threat : threatLevel > 0.3 ? COLORS.warning : COLORS.safe;
      ctx.fillStyle = barColor;
      ctx.fillRect(barX, barY, fill, 6);

      ctx.fillStyle = COLORS.text;
      ctx.font = '9px "Share Tech Mono", monospace';
      ctx.fillText('THREAT LEVEL', barX, barY - 4);

      if (phase >= PHASES.LATERAL && phase <= PHASES.EXFIL) {
        const flicker = Math.sin(time * 0.01) > 0 ? 1 : 0.3;
        ctx.fillStyle = `rgba(255, 51, 51, ${flicker * 0.7})`;
        ctx.font = '13px "Orbitron", sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText('⚠ INTRUSION ACTIVE ⚠', w / 2, 30);
        ctx.textAlign = 'left';
      }

      const borderPad = 10;
      ctx.strokeStyle = `rgba(0, 255, 102, 0.08)`;
      ctx.lineWidth = 1;
      ctx.strokeRect(borderPad, borderPad, w - borderPad * 2, h - borderPad * 2);

      ctx.fillStyle = `rgba(0, 255, 102, 0.5)`;
      ctx.font = '9px "Share Tech Mono", monospace';
      ctx.fillText('■', borderPad + 4, borderPad + 14);
      ctx.fillStyle = COLORS.text;
      ctx.fillText('SECURITY_OPS', borderPad + 18, borderPad + 14);
    }

    const draw = (time) => {
      ctx.fillStyle = 'rgba(0, 0, 0, 0.15)';
      ctx.fillRect(0, 0, w, h);

      if (frame % 120 === 0) {
        ctx.fillStyle = 'rgba(0, 0, 0, 0.05)';
        ctx.fillRect(0, 0, w, h);
      }

      const elapsed = time - phaseStart;
      const phaseDuration = PHASE_DURATIONS[phase];

      if (elapsed >= phaseDuration) {
        phase = (phase + 1) % Object.keys(PHASES).length;
        phaseStart = time;

        if (phase === PHASES.MONITORING) {
          network.nodes.forEach(n => {
            n.compromised = false;
          });
          quarantineNodes.clear();
          attackerNode = null;
          attackPath = [];
          infectionRadius = 0;
          traffic.length = 0;
          dataParticles.length = 0;
          logLines = [];
        }

        if (phase === PHASES.LATERAL) {
          initAttack();
          network.nodes[attackPath[0]].compromised = true;
        }

        if (phase === PHASES.RESPONSE) {
          activateQuarantine();
        }
      }

      if (phase === PHASES.LATERAL && frame % 30 === 0) {
        propagateInfection();
      }

      if (phase >= PHASES.LATERAL && attackerNode && frame % 20 === 0 && attackPath.length > 0) {
        const lastIdx = attackPath[attackPath.length - 1];
        const n = network.nodes[lastIdx];
        attackerNode.x = n.x;
        attackerNode.y = n.y;
      }

      spawnTraffic();
      if (phase === PHASES.EXFIL && frame % 10 === 0) {
        spawnDataParticle();
      }

      drawEdges();
      drawTraffic();
      drawNodes(time);
      drawScanLine(time);
      drawInfectionRadius(time);
      drawAttacker(time);
      drawDataExfil(time);
      drawQuarantine(time);
      drawHUD(time);

      frame++;
      animId = requestAnimationFrame(draw);
    };

    animId = requestAnimationFrame(draw);

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('resize', resize);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      className="cyber-incident-canvas"
      style={{
        position: 'fixed',
        top: 0,
        left: 0,
        width: '100%',
        height: '100%',
        zIndex: 0,
        pointerEvents: 'none',
        opacity: 0.35,
      }}
    />
  );
};

export default CyberIncident;
