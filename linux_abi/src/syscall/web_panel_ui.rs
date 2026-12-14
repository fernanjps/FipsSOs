#![forbid(unsafe_code)]

//! Self-contained OPNsense-style dark administrative web panel (`FipSOs v9.11.1 Hybrid Node`).
//! 100% offline: zero external CDNs, fonts, or scripts.

pub const FAVICON_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#1b1726"/><path d="M9 7h14v4H13v4h8v4h-8v6H9z" fill="#f59e0b"/></svg>"##;

pub const PANEL_HTML: &str = r##"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>FipSOs v9.11.1 Hybrid Node</title>
<link rel="icon" type="image/svg+xml" href="/favicon.ico">
<style>
:root{--bg:#0e1017;--panel:#171a24;--panel2:#1f2433;--border:#2b3145;--accent:#f59e0b;--accent2:#fb923c;--ok:#22c55e;--err:#ef4444;--txt:#e5e7eb;--muted:#9ca3af;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--sans:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--txt);font-family:var(--sans);font-size:14px;line-height:1.5;min-height:100vh}
header{display:flex;align-items:center;justify-content:space-between;padding:12px 20px;background:var(--panel);border-bottom:1px solid var(--border);position:sticky;top:0;z-index:10;gap:12px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:16px;letter-spacing:.3px}
.logo{width:28px;height:28px;border-radius:6px;background:linear-gradient(135deg,#f59e0b,#ea580c);color:#111;display:grid;place-items:center;font-weight:900;font-family:var(--mono)}
.hdr-right{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.pill{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;background:var(--panel2);border:1px solid var(--border);font-size:12px;color:var(--muted)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--muted)}
.dot.ok{background:var(--ok);box-shadow:0 0 8px var(--ok)}
.dot.err{background:var(--err)}
button{background:var(--panel2);color:var(--txt);border:1px solid var(--border);padding:6px 12px;border-radius:6px;cursor:pointer;font-size:13px;transition:.15s}
button:hover{border-color:var(--accent);color:#fff}
button.primary{background:var(--accent);color:#111;border-color:var(--accent);font-weight:600}
button.primary:hover{background:var(--accent2)}
nav{display:flex;gap:6px;padding:12px 20px 0;border-bottom:1px solid var(--border);background:var(--panel)}
.tab{padding:8px 14px;border:none;border-bottom:2px solid transparent;border-radius:6px 6px 0 0;background:transparent;color:var(--muted);font-weight:600}
.tab.active{color:var(--accent);border-bottom-color:var(--accent);background:var(--bg)}
main{max-width:1200px;margin:0 auto;padding:20px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:14px;margin-bottom:18px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px}
.card h3{font-size:12px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted);margin-bottom:8px}
.metric{font-size:22px;font-weight:700;font-family:var(--mono)}
.sub{font-size:12px;color:var(--muted);margin-top:4px;font-family:var(--mono)}
.bar{height:8px;background:var(--panel2);border-radius:4px;overflow:hidden;margin-top:10px}
.bar-fill{height:100%;background:linear-gradient(90deg,var(--accent),var(--accent2));width:0;transition:width .3s}
.section{display:none}
.section.active{display:block}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--border)}
th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.5px;background:var(--panel2)}
.badge{display:inline-block;padding:2px 7px;border-radius:4px;font-size:11px;font-family:var(--mono);background:var(--panel2);border:1px solid var(--border);margin:1px 3px 1px 0}
.badge.ok{border-color:#14532d;color:#4ade80;background:#052e16}
.badge.warn{border-color:#78350f;color:#fbbf24;background:#451a03}
.badge.off{border-color:#450a0a;color:#f87171;background:#2a0a0a}
.term-bar{display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap}
input[type=text],input[type=password]{flex:1;min-width:200px;background:var(--bg);color:var(--txt);border:1px solid var(--border);border-radius:6px;padding:8px 12px;font-family:var(--mono);font-size:13px}
input:focus{outline:none;border-color:var(--accent)}
pre{background:#090b10;border:1px solid var(--border);border-radius:8px;padding:14px;font-family:var(--mono);font-size:12px;overflow-x:auto;white-space:pre-wrap;min-height:220px;max-height:460px;overflow-y:auto;color:#d1d5db}
.quick{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}
.quick button{font-size:12px;padding:4px 9px;font-family:var(--mono)}
#loginModal{position:fixed;inset:0;background:rgba(8,10,16,.92);display:flex;align-items:center;justify-content:center;z-index:50;padding:16px}
#loginModal.hidden{display:none}
.login-box{width:100%;max-width:400px;background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:24px}
.login-box h2{font-size:18px;margin-bottom:6px}
.login-box p{color:var(--muted);font-size:13px;margin-bottom:16px}
.login-err{color:var(--err);font-size:12px;margin-top:8px;min-height:18px}
.tbl-wrap{overflow-x:auto}
</style>
</head>
<body>
<div id="loginModal">
  <div class="login-box">
    <div class="brand" style="margin-bottom:14px"><div class="logo">F</div><span>FipSOs v9.11.1 Hybrid Node</span></div>
    <h2>Autenticacion del Nodo</h2>
    <p>Introduce el token que muestra <code>webpanel status</code> en la consola de FipSOs.</p>
    <form id="loginForm" style="display:flex;flex-direction:column;gap:10px">
      <input id="tokenInput" type="password" placeholder="Token Bearer / X-FipSOs-Token" autocomplete="off" required>
      <button class="primary" type="submit">Acceder al Panel</button>
    </form>
    <div id="loginErr" class="login-err"></div>
  </div>
</div>

<header>
  <div class="brand">
    <div class="logo">F</div>
    <span>FipSOs v9.11.1 Hybrid Node</span>
  </div>
  <div class="hdr-right">
    <span class="pill"><span id="connDot" class="dot"></span><span id="connTxt">Desconectado</span></span>
    <span class="pill">Modo: <strong id="nodeMode" style="color:var(--accent)">--</strong></span>
    <button id="refreshBtn" type="button">Actualizar</button>
    <button id="logoutBtn" type="button">Cerrar sesion</button>
  </div>
</header>

<nav>
  <button class="tab active" data-tab="overview">Resumen</button>
  <button class="tab" data-tab="containers">Contenedores</button>
  <button class="tab" data-tab="firewall">Firewall Ring 0</button>
  <button class="tab" data-tab="security">Seguridad &amp; Capacidades</button>
  <button class="tab" data-tab="console">Consola Remota</button>
</nav>

<main>
  <section id="tab-overview" class="section active">
    <div class="grid">
      <div class="card">
        <h3>Memoria Fisica (RAM)</h3>
        <div id="memVal" class="metric">-- KiB</div>
        <div id="memSub" class="sub">UsedFr: -- | FreeFr: --</div>
        <div class="bar"><div id="memBar" class="bar-fill"></div></div>
      </div>
      <div class="card">
        <h3>Kernel &amp; Uptime</h3>
        <div id="verVal" class="metric">--</div>
        <div id="upSub" class="sub">Uptime: -- s</div>
      </div>
      <div class="card">
        <h3>Red &amp; Servicio Web</h3>
        <div id="ipVal" class="metric">--</div>
        <div id="netMeta" class="sub">Mask: -- | Mode: -- | Lease: --</div>
        <div id="webSub" class="sub">GW: -- | DNS: -- | Req: 0</div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">
          <button id="dhcpBtn" type="button">Renovar DHCP</button>
          <button id="staticToggleBtn" type="button">IP Estatica</button>
        </div>
        <form id="staticNetForm" style="display:none;flex-direction:column;gap:6px;margin-top:8px">
          <input id="netIp" type="text" placeholder="IP (ej: 192.168.76.77)" style="min-width:0;padding:5px 8px">
          <input id="netMask" type="text" placeholder="Mascara (ej: 255.255.255.0)" style="min-width:0;padding:5px 8px">
          <input id="netGw" type="text" placeholder="Gateway (ej: 192.168.76.2)" style="min-width:0;padding:5px 8px">
          <input id="netDns" type="text" placeholder="DNS (opcional)" style="min-width:0;padding:5px 8px">
          <button class="primary" type="submit">Aplicar Red</button>
        </form>
        <div id="netCfgMsg" class="sub"></div>
      </div>
      <div class="card">
        <h3>Drivers Hardware PCIe</h3>
        <div id="drvBadges" style="margin-top:6px"></div>
      </div>
    </div>
    <div class="card">
      <h3>Estado del Framekernel</h3>
      <div id="summaryNote" class="sub">Esperando telemetria en vivo del nodo FipSOs v9.1...</div>
    </div>
  </section>

  <section id="tab-containers" class="section">
    <div class="card" style="margin-bottom:14px">
      <h3>Lanzar Contenedor (POST /api/containers/action)</h3>
      <form id="ctrRunForm" class="term-bar">
        <input id="ctrImg" type="text" placeholder="Imagen (ej: alpine:mini)" value="alpine:mini" style="min-width:140px">
        <input id="ctrName" type="text" placeholder="Nombre (ej: web1)" style="min-width:120px">
        <input id="ctrCmd" type="text" placeholder="Comando (ej: /bin/sh -c ...)" style="min-width:200px">
        <button class="primary" type="submit">Lanzar</button>
      </form>
      <div id="ctrMsg" class="sub"></div>
    </div>
    <div class="card" style="margin-bottom:14px">
      <h3>Contenedores Activos &amp; Detenidos (GET /api/containers)</h3>
      <div class="tbl-wrap"><table>
        <thead><tr><th>ID</th><th>Nombre</th><th>Imagen</th><th>Estado</th><th>PID</th><th>Acciones</th></tr></thead>
        <tbody id="ctrBody"><tr><td colspan="6" class="sub">Sin contenedores</td></tr></tbody>
      </table></div>
    </div>
    <div class="card"><h3>Logs del Contenedor</h3><pre id="ctrLogOut" style="min-height:110px">Selecciona Logs en un contenedor.</pre></div>
  </section>

  <section id="tab-firewall" class="section">
    <div class="card" style="margin-bottom:14px">
      <h3>Firewall Ring 0 (GET/POST /api/firewall)</h3>
      <div id="fwStats" class="sub" style="margin-bottom:10px">Policy: ALLOW | Allowed: 0 | Dropped: 0</div>
      <form id="fwAddForm" class="term-bar">
        <input id="fwAct" type="text" placeholder="allow|deny" value="deny" style="min-width:90px">
        <input id="fwProto" type="text" placeholder="tcp|udp|icmp|any" value="icmp" style="min-width:100px">
        <input id="fwSrc" type="text" placeholder="any o IP/pref" value="any" style="min-width:130px">
        <input id="fwPort" type="text" placeholder="puerto o 0" value="0" style="min-width:90px">
        <button class="primary" type="submit">Agregar Regla</button>
        <button id="fwResetBtn" type="button">Reset</button>
      </form>
      <div id="fwMsg" class="sub"></div>
    </div>
    <div class="card">
      <h3>Reglas Activas</h3>
      <div class="tbl-wrap"><table>
        <thead><tr><th>ID</th><th>Accion</th><th>Proto</th><th>Origen</th><th>Puerto</th><th>Hits</th><th></th></tr></thead>
        <tbody id="fwBody"><tr><td colspan="7" class="sub">Sin reglas</td></tr></tbody>
      </table></div>
    </div>
  </section>

  <section id="tab-security" class="section">
    <div class="card" style="margin-bottom:16px">
      <h3>Capacidades Ring 0 en Tiempo Real (/sys/fipsos/caps)</h3>
      <div class="tbl-wrap">
        <table>
          <thead><tr><th>PID</th><th>Proceso</th><th>Mascara Hex</th><th>Capacidades Activas</th></tr></thead>
          <tbody id="capsBody"><tr><td colspan="4" class="sub">Sin datos</td></tr></tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h3>Perfiles de Aplicaciones (/etc/fipsos/apps.conf)</h3>
      <div class="tbl-wrap">
        <table>
          <thead><tr><th>Aplicacion</th><th>Binario</th><th>Icono</th><th>Perfil de Capacidades</th></tr></thead>
          <tbody id="appsBody"><tr><td colspan="4" class="sub">Sin datos</td></tr></tbody>
        </table>
      </div>
    </div>
  </section>

  <section id="tab-console" class="section">
    <div class="card">
      <h3>Consola de Diagnostico Remoto (POST /api/exec)</h3>
      <div class="quick">
        <button type="button" data-cmd="uname -a">uname -a</button>
        <button type="button" data-cmd="cat /sys/fipsos/hwmon">hwmon</button>
        <button type="button" data-cmd="cat /sys/fipsos/caps">caps</button>
        <button type="button" data-cmd="cat /proc/meminfo">meminfo</button>
        <button type="button" data-cmd="ps">ps</button>
        <button type="button" data-cmd="net">net</button>
        <button type="button" data-cmd="ping">ping</button>
        <button type="button" data-cmd="arp">arp</button>
        <button type="button" data-cmd="dmesg">dmesg</button>
        <button type="button" data-cmd="bootcfg status">bootcfg</button>
      </div>
      <form id="execForm" class="term-bar">
        <input id="cmdInput" type="text" placeholder="Ej: cat /sys/fipsos/hwmon" autocomplete="off">
        <button class="primary" type="submit">Ejecutar</button>
      </form>
      <pre id="termOut">Listo. Introduce un comando de diagnostico del nodo.</pre>
    </div>
  </section>
</main>

<script>
(function(){
  const KEY='fipsos_v78_token';
  let timer=null;
  let session=0;
  let refreshing=null;
  const $=id=>document.getElementById(id);
  const getTok=()=>sessionStorage.getItem(KEY)||'';

  function showLogin(msg){
    $('loginErr').textContent=msg||'';
    $('loginModal').classList.remove('hidden');
    $('tokenInput').focus();
    $('connDot').className='dot err';
    $('connTxt').textContent='No autenticado';
    if(timer){clearInterval(timer);timer=null;}
  }

  async function api(path,opts={}){
    const current=session;
    const headers=Object.assign({'X-FipSOs-Token':getTok()},opts.headers||{});
    const res=await fetch(path,Object.assign({},opts,{headers}));
    if(current!==session) throw new Error('stale');
    if(res.status===401){
      session++;
      sessionStorage.removeItem(KEY);
      showLogin('Token invalido o sesion expirada (401).');
      throw new Error('401');
    }
    if(!res.ok) throw new Error('HTTP '+res.status);
    const data=await res.json();
    if(current!==session) throw new Error('stale');
    return data;
  }

  function textNode(tag,text,cls){
    const node=document.createElement(tag);
    if(cls) node.className=cls;
    node.textContent=text;
    return node;
  }

  function badge(label,cls){
    return textNode('span',label,'badge '+cls);
  }

  function capabilityCell(caps,cls){
    const cell=document.createElement('td');
    cell.append(...String(caps).split(',').map(cap=>badge(cap,cls)));
    return cell;
  }

  function renderRows(id,entries,cells,empty){
    const rows=entries.map(entry=>{
      const row=document.createElement('tr');
      row.append(...cells(entry));
      return row;
    });
    if(rows.length===0){
      const row=document.createElement('tr');
      const cell=textNode('td',empty,'sub');
      cell.colSpan=4;
      row.append(cell);
      rows.push(row);
    }
    $(id).replaceChildren(...rows);
  }

  async function refreshAll(){
    if(!getTok()||refreshing===session) return;
    const current=session;
    refreshing=current;
    try{
      const st=await api('/api/status');
      $('connDot').className='dot ok';
      $('connTxt').textContent='En vivo';
      $('nodeMode').textContent=st.mode||'appliance';
      const pct=st.memory.total_kib?Math.round((st.memory.used_kib*100)/st.memory.total_kib):0;
      $('memVal').textContent=st.memory.used_kib+' / '+st.memory.total_kib+' KiB';
      $('memSub').textContent='UsedFr: '+st.memory.used_frames+' | FreeFr: '+st.memory.free_frames+' ('+pct+'%)';
      $('memBar').style.width=pct+'%';
      $('verVal').textContent=st.version;
      $('upSub').textContent='Uptime: '+st.uptime_sec+' s';
      $('ipVal').textContent=st.drivers.ip+':'+st.webpanel.port;
      $('netMeta').textContent='Mask: '+(st.drivers.netmask||'--')+' | Mode: '+(st.drivers.net_mode||'--')+' | Lease: '+(st.drivers.lease_secs||0)+'s';
      $('webSub').textContent='GW: '+(st.drivers.gateway||st.drivers.gw)+' | DNS: '+(st.drivers.dns||'--')+' | Reqs: '+st.webpanel.total_requests;
      const nicName=st.drivers.nic_driver&&st.drivers.nic_driver!=='none'?st.drivers.nic_driver:'NIC';
      const nicOk=Boolean(st.drivers.nic_link);
      const labels=[[nicName,nicOk],['AHCI',st.drivers.ahci],
        ['NVMe',st.drivers.nvme],['xHCI',st.drivers.xhci]];
      const badges=labels.map(([label,ok])=>badge(label+(ok?' ON':' OFF'),ok?'ok':'off'));
      if(st.drivers.xhci&&st.drivers.xhci_hid){
        const h=st.drivers.xhci_hid;
        badges.push(badge('HID kbd='+h.kbd+' mouse='+h.mouse+' ev='+h.events,h.kbd+h.mouse>0?'ok':'warn'));
      }
      if(st.drivers.usb_msc&&st.drivers.usb_msc.present){
        const u=st.drivers.usb_msc;
        badges.push(badge('USB-MSC '+u.capacity_mib+'MiB '+(u.mount_point||'raw'),u.mounted?'ok':'warn'));
      }
      const legacy=[st.drivers.ohci?'OHCI':'',st.drivers.ehci?'EHCI':''].filter(Boolean);
      if(legacy.length) badges.push(badge('USB '+legacy.join('/'),'ok'));
      $('drvBadges').replaceChildren(...badges);
      $('summaryNote').textContent=st.banner+' | Kernel '+st.version+' | Modo '+st.mode+' | Refresco automatico cada 3 s.';

      const caps=await api('/api/caps');
      renderRows('capsBody',caps.entries||[],e=>[
        textNode('td',e.pid,'sub'),textNode('td',e.name),
        textNode('td',e.caps_hex,'sub'),capabilityCell(e.caps||'none','warn')
      ],'Sin procesos activos');

      const apps=await api('/api/apps');
      renderRows('appsBody',apps.apps||[],a=>[
        textNode('td',a.title),textNode('td',a.exec,'sub'),
        textNode('td',a.icon,'sub'),capabilityCell(a.caps||'all','ok')
      ],'Sin aplicaciones registradas');

      const ctrs=await api('/api/containers');
      renderRows('ctrBody',ctrs.containers||[],c=>{
        const td=document.createElement('td');
        const mk=(lbl,act,f)=>{const b=textNode('button',lbl);b.onclick=()=>ctrAct(act,c.name||String(c.id),f);return b;};
        td.append(mk('Logs','logs',false),' ',mk('Stop','stop',false),' ',mk('Rm','rm',true));
        return [textNode('td',c.short_id||c.id,'sub'),textNode('td',c.name),textNode('td',c.image,'sub'),
          badge(c.status,c.status==='RUNNING'?'ok':'warn'),textNode('td',c.pid,'sub'),td];
      },'Sin contenedores');

      const fw=await api('/api/firewall');
      $('fwStats').textContent=`Policy: ${fw.policy} | Rules: ${fw.rule_count} | rx_allowed: ${fw.rx_allowed} | rx_dropped: ${fw.rx_dropped}`;
      renderRows('fwBody',fw.rules||[],r=>{
        const td=document.createElement('td');
        const b=textNode('button','Del');b.onclick=()=>fwDel(r.id);td.append(b);
        return [textNode('td',r.id,'sub'),badge(r.action.toUpperCase(),r.action==='deny'?'off':'ok'),
          textNode('td',r.proto,'sub'),textNode('td',r.src,'sub'),textNode('td',r.dst_port||'any','sub'),
          textNode('td',r.hits,'sub'),td];
      },'Sin reglas activas');
    }catch(e){
      if(current===session){
        $('connDot').className='dot err';
        $('connTxt').textContent='Sin enlace';
      }
    }finally{
      if(refreshing===current) refreshing=null;
    }
  }

  function startPolling(){
    $('loginModal').classList.add('hidden');
    if(timer) clearInterval(timer);
    timer=setInterval(refreshAll,3000);
    refreshAll();
  }

  $('loginForm').addEventListener('submit',async ev=>{
    ev.preventDefault();
    const tok=$('tokenInput').value;
    if(!/^[!-~]{6,127}$/.test(tok)){
      showLogin('El token debe tener de 6 a 127 caracteres ASCII visibles.');
      return;
    }
    const current=++session;
    sessionStorage.setItem(KEY,tok);
    try{
      await api('/api/status');
      $('tokenInput').value='';
      startPolling();
    }catch(e){
      if(current===session){
        sessionStorage.removeItem(KEY);
        showLogin(e.message);
      }
    }
  });

  $('logoutBtn').addEventListener('click',()=>{
    session++;
    sessionStorage.removeItem(KEY);
    showLogin('Sesion cerrada.');
  });
  $('refreshBtn').addEventListener('click',refreshAll);

  document.querySelectorAll('.tab').forEach(btn=>{
    btn.addEventListener('click',()=>{
      document.querySelectorAll('.tab').forEach(b=>b.classList.remove('active'));
      document.querySelectorAll('.section').forEach(s=>s.classList.remove('active'));
      btn.classList.add('active');
      $('tab-'+btn.dataset.tab).classList.add('active');
    });
  });

  async function runCmd(cmd){
    if(!cmd) return;
    $('termOut').textContent='$ '+cmd+'\nEjecutando...';
    try{
      const r=await api('/api/exec',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({cmd})});
      $('termOut').textContent='$ '+cmd+'\n'+(r.output||'(sin salida)')+(r.truncated?'\n[salida truncada]':'');
    }catch(e){
      if(e.message!=='stale') $('termOut').textContent='$ '+cmd+'\nError: '+e.message;
    }
  }

  $('execForm').addEventListener('submit',ev=>{
    ev.preventDefault();
    runCmd($('cmdInput').value.trim());
  });
  $('dhcpBtn').addEventListener('click',async()=>{
    $('netCfgMsg').textContent='Solicitando renovacion DHCPv4...';
    try{
      await api('/api/netcfg',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode:'dhcp'})});
      $('netCfgMsg').textContent='DHCPv4 programado. Si cambia la IP, consulta netcfg status en la consola.';
    }catch(e){$('netCfgMsg').textContent='Error: '+e.message;}
  });
  $('staticToggleBtn').addEventListener('click',()=>{
    const f=$('staticNetForm');
    f.style.display=f.style.display==='none'?'flex':'none';
  });
  $('staticNetForm').addEventListener('submit',async ev=>{
    ev.preventDefault();
    $('netCfgMsg').textContent='Aplicando configuracion estatica...';
    try{
      const payload={mode:'static',ip:$('netIp').value.trim(),netmask:$('netMask').value.trim(),gateway:$('netGw').value.trim(),dns:$('netDns').value.trim()};
      await api('/api/netcfg',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
      $('netCfgMsg').textContent=`IP ${payload.ip} programada. Abre el panel en esa direccion cuando se aplique el cambio.`;
    }catch(e){$('netCfgMsg').textContent='Error: '+e.message;}
  });
  document.querySelectorAll('.quick button').forEach(b=>{
    b.addEventListener('click',()=>{$('cmdInput').value=b.dataset.cmd;runCmd(b.dataset.cmd);});
  });

  async function ctrAct(action,target,force){
    try{
      const r=await api('/api/containers/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,target,force})});
      if(action==='logs') $('ctrLogOut').textContent=r.logs||'(sin salida)';
      else{$('ctrMsg').textContent='OK: '+action+' '+target;refreshAll();}
    }catch(e){$('ctrMsg').textContent='Error: '+e.message;}
  }
  $('ctrRunForm').addEventListener('submit',async ev=>{
    ev.preventDefault();
    try{
      await api('/api/containers/action',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({action:'run',image:$('ctrImg').value.trim(),name:$('ctrName').value.trim(),cmd:$('ctrCmd').value.trim()})});
      $('ctrMsg').textContent='Contenedor programado.';setTimeout(refreshAll,600);
    }catch(e){$('ctrMsg').textContent='Error: '+e.message;}
  });
  async function fwDel(id){
    try{await api('/api/firewall',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'del',id})});refreshAll();}
    catch(e){$('fwMsg').textContent='Error: '+e.message;}
  }
  $('fwAddForm').addEventListener('submit',async ev=>{
    ev.preventDefault();
    try{
      await api('/api/firewall',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({action:'add',rule_action:$('fwAct').value.trim(),proto:$('fwProto').value.trim(),src:$('fwSrc').value.trim(),dst_port:Number($('fwPort').value)||0})});
      $('fwMsg').textContent='Regla agregada.';refreshAll();
    }catch(e){$('fwMsg').textContent='Error: '+e.message;}
  });
  $('fwResetBtn').addEventListener('click',async()=>{
    try{await api('/api/firewall',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'reset'})});$('fwMsg').textContent='Firewall reseteado.';refreshAll();}
    catch(e){$('fwMsg').textContent='Error: '+e.message;}
  });

  if(getTok()) startPolling();
  else showLogin('');
})();
</script>
</body>
</html>
"##;
