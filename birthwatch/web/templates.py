"""HTML renderers built faithfully on birthwatch-stamp-ui.html design."""

from __future__ import annotations

import html
import re


def render_stamp_desk_html(base_url: str) -> str:
    """Render the main BirthWatch inspection desk using birthwatch-stamp-ui.html styling."""
    safe_base = base_url.rstrip("/")
    demo_fake = html.escape(f"{safe_base}/demo/fake-bank-kyc-verify", quote=True)
    demo_clean = html.escape(f"{safe_base}/demo/public-library-info", quote=True)
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BirthWatch — Website Inspection Desk</title>
<link rel="icon" href="/favicon.ico" type="image/svg+xml">
<link href="https://fonts.googleapis.com/css2?family=Bungee&family=Courier+Prime:wght@700&family=Nunito:wght@700;800&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:#14A39A;background-image:radial-gradient(#ffffff33 2px,transparent 2px);background-size:26px 26px;font:700 15px Nunito,system-ui,sans-serif;color:#1C1E4A;padding:18px 18px 42px}
.readme-corner{position:fixed;top:12px;right:14px;z-index:50;background:#FFFDF6;color:#1C1E4A;border:2px solid #1C1E4A;border-radius:99px;padding:4px 10px;font:800 11px Nunito,system-ui,sans-serif;text-decoration:none;box-shadow:2px 2px 0 #1C1E4A;opacity:.92;letter-spacing:.3px}
.readme-corner:hover{background:#FFD23F;opacity:1}
h1{font:400 32px Bungee,system-ui;color:#fff;text-align:center;margin:8px 0 0;text-shadow:3px 3px 0 #1C1E4A}
.sub{text-align:center;color:#1C1E4A;margin:4px 0 14px;font-size:15px}
.form{display:flex;gap:10px;max-width:680px;margin:0 auto 12px;flex-wrap:wrap}
input{flex:1;min-width:220px;border:3px solid #1C1E4A;border-radius:99px;padding:12px 18px;font:700 15px 'Courier Prime',monospace;background:#FFFDF6;color:#1C1E4A}
button{border:3px solid #1C1E4A;border-radius:99px;background:#FFD23F;box-shadow:4px 4px 0 #1C1E4A;padding:10px 18px;font:800 15px Nunito,sans-serif;color:#1C1E4A;cursor:pointer}
button:active{transform:translate(3px,3px);box-shadow:1px 1px 0 #1C1E4A}
button:disabled{opacity:.6;cursor:wait}
.picks{display:flex;gap:10px;justify-content:center;flex-wrap:wrap;margin-bottom:14px}
.picks button{font-size:13px;padding:7px 14px;background:#FFFDF6}
.stage{position:relative;min-height:610px;max-width:680px;margin:auto;overflow:visible}
.folder{position:absolute;inset:18px 8px 6px;background:#F2B950;border:3px solid #1C1E4A;border-radius:18px;transform:rotate(-2deg);pointer-events:none}
.paper{position:relative;z-index:2;margin:28px 22px 18px;background:#FFFDF6;border:3px solid #1C1E4A;border-radius:10px;padding:20px 22px 26px;box-shadow:8px 10px 0 #0005;min-height:540px}
.shake{animation:shake .3s}
@keyframes shake{25%{transform:translate(-5px,6px) rotate(-1deg)}60%{transform:translate(4px,-2px) rotate(.6deg)}}
.paper-head{display:flex;justify-content:space-between;align-items:baseline;border-bottom:3px dashed #1C1E4A;padding-bottom:8px;gap:10px;flex-wrap:wrap}
.paper h2{font:400 18px Bungee,system-ui;margin:0}
.iso-tag{font:700 11px 'Courier Prime',monospace;background:#E6E8F5;border:1.5px solid #1C1E4A;border-radius:99px;padding:2px 9px}
#name{font:700 16px 'Courier Prime',monospace;overflow-wrap:anywhere;margin:12px 0;background:#F4F5FA;padding:8px 12px;border-radius:8px;border:2px solid #1C1E4A}
.clue{padding:9px 13px;margin-bottom:9px;border-radius:10px;border:2px solid #1C1E4A;animation:pop .32s;line-height:1.38}
@keyframes pop{from{transform:scale(.85);opacity:0}}
.clue-label{font:400 12px Bungee,system-ui;display:block;margin-bottom:2px;letter-spacing:.3px;opacity:.88}
.field-chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}
.chip{font-size:12px;font-weight:800;padding:2px 9px;border-radius:99px;border:2px solid #1C1E4A;background:#FFD9D6}
.chip.medium{background:#FFF0C2}
.chip.low{background:#E6E8F5}
.shot-box{margin:12px 0 6px;border:2.5px solid #1C1E4A;border-radius:10px;overflow:hidden;background:#EDEFF5;display:none}
.shot-cap{font:700 11px 'Courier Prime',monospace;padding:5px 10px;border-bottom:2px solid #1C1E4A;background:#FFF6D6}
.shot-box img{display:block;width:100%;max-height:280px;object-fit:cover;object-position:top}
.redirects-list{margin:6px 0 0;padding-left:18px;font:700 12px 'Courier Prime',monospace;overflow-wrap:anywhere}
.stamp-slot{min-height:108px;display:flex;flex-direction:column;align-items:center;justify-content:center;margin-top:16px}
#mark{font:400 30px Bungee,system-ui;border:7px double currentColor;border-radius:12px;padding:8px 20px;white-space:nowrap;text-align:center;transform:rotate(-7deg);display:none;background:#FFFDF6EE}
#mark-note{font:800 12px Nunito,system-ui,sans-serif;color:#1B7F3B;margin-top:10px;display:none;text-align:center}
.lens{position:absolute;z-index:10;left:60px;top:90px;width:100px;opacity:0;pointer-events:none}
#hand{position:absolute;z-index:20;left:calc(50% - 110px);bottom:70px;width:220px;opacity:0;pointer-events:none;filter:drop-shadow(10px 14px 6px #0004)}
#say{text-align:center;color:#fff;font-size:17px;min-height:24px;margin:14px 0 6px;text-shadow:1px 1px 0 #1C1E4A}
.tiny-meta{text-align:center;font-size:12px;color:#1C1E4A;opacity:.85;max-width:640px;margin:0 auto}
.reasons{margin:6px 0 0;padding-left:18px;font-size:13px}
</style>
</head>
<body>
<a class="readme-corner" href="/readme" title="Read project README">README</a>
<h1>BirthWatch</h1>
<p class="sub">Paste any link. We open it in isolation and tell you what it wants before you visit.</p>
<div class="form">
  <input id="site" type="url" aria-label="Website URL" placeholder="https://example.com/" value="__DEMO_FAKE__">
  <button id="go">Inspect</button>
</div>
<div class="picks">
  <button type="button" data-v="__DEMO_FAKE__">Try fake login demo</button>
  <button type="button" data-v="__DEMO_CLEAN__">Try clean library demo</button>
  <button type="button" data-v="https://example.com/">Try example.com</button>
  <button type="button" data-v="http://127.0.0.1/">Try blocked local link</button>
</div>
<div class="stage">
  <div class="folder"></div>
  <div class="paper" id="paper">
    <div class="paper-head">
      <h2>Case file</h2>
      <span class="iso-tag" id="iso-tag">Isolated inspector ready</span>
    </div>
    <div id="name">Paste a URL above and hit Inspect</div>
    <div id="clues"></div>
    <div class="shot-box" id="shot-box">
      <div class="shot-cap">Captured preview (read-only image — page never opened on your device)</div>
      <img id="shot-img" alt="Isolated screenshot preview of inspected page">
    </div>
    <div class="stamp-slot">
      <div id="mark"></div>
      <div id="mark-note"></div>
    </div>
  </div>
  <svg class="lens" id="lens" viewBox="0 0 100 100" aria-hidden="true" fill="none" stroke="#1C1E4A" stroke-width="7" stroke-linecap="round">
    <circle cx="40" cy="40" r="30" fill="#9BE7FF66"/><path d="M62 62l28 28" stroke-width="12"/>
  </svg>
  <svg id="hand" viewBox="0 0 220 300" aria-hidden="true" stroke="#1C1E4A" stroke-width="5" stroke-linejoin="round">
    <path d="M122 0h98l-42 112-76-28z" fill="#3D4EDB"/><path d="M104 78l78 30-12 30-80-30z" fill="#fff"/>
    <rect x="90" y="150" width="40" height="92" rx="14" fill="#8A4B24"/><rect x="45" y="238" width="130" height="36" rx="8" fill="#B5652F"/><rect id="ink" x="55" y="274" width="110" height="22" rx="4" fill="#C62828"/>
    <path d="M88 108q-34 10-38 46-4 30 18 34 14 2 17-22l8-12v34q2 20 20 18t18-22v-4q4 18 20 14t15-24q14 8 22-10 7-20-6-54z" fill="#FFC9A0"/>
  </svg>
</div>
<p id="say" aria-live="assertive"></p>
<p class="tiny-meta">Passive inspection only: http/https only, local/private/cloud-metadata IPs blocked, downloads blocked, never types into or submits forms. Page text is treated strictly as data.</p>
<script>
const $=i=>document.getElementById(i),calm=matchMedia('(prefers-reduced-motion:reduce)').matches;
let t=[],anims=[],busy=false;
const later=(f,ms)=>t.push(setTimeout(f,ms));
function clearRun(){t.forEach(clearTimeout);t=[];anims.forEach(a=>a.cancel());anims=[];}
function addCard(label,text,bg,extraNode){
  const d=document.createElement('div');
  d.className='clue';
  d.style.background=bg;
  const lbl=document.createElement('span');
  lbl.className='clue-label';
  lbl.textContent=label;
  const body=document.createElement('span');
  body.textContent=text;
  d.appendChild(lbl);
  d.appendChild(body);
  if(extraNode)d.appendChild(extraNode);
  $('clues').appendChild(d);
}
function showStamp(report){
  const m=$('mark'),note=$('mark-note');
  m.textContent=report.verdict;
  m.style.color=report.verdict_color;
  m.style.fontSize=report.verdict.length>11?'22px':'30px';
  m.style.display='block';
  if(report.verdict_note){
    note.textContent=report.verdict_note;
    note.style.display='block';
  }else{
    note.style.display='none';
  }
  $('say').textContent='Verdict: '+report.verdict+(report.verdict_note?' — '+report.verdict_note:'');
}
async function inspect(raw){
  const v=(raw||'').trim();
  if(!v||busy)return;
  busy=true;$('go').disabled=true;
  clearRun();
  $('site').value=v;
  $('name').textContent=v;
  $('clues').textContent='';
  $('mark').style.display='none';
  $('mark-note').style.display='none';
  $('shot-box').style.display='none';
  $('say').textContent='Inspecting in isolation…';
  if(!calm){
    anims.push($('lens').animate([
      {opacity:1,transform:'translate(0,0)'},
      {opacity:1,transform:'translate(290px,45px)'},
      {opacity:1,transform:'translate(50px,190px)'},
      {opacity:1,transform:'translate(260px,220px)'},
      {opacity:0,transform:'translate(160px,130px)'}
    ],{duration:2600,iterations:Infinity,easing:'ease-in-out'}));
  }
  let res;
  try{
    res=await fetch('/api/inspect',{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({url:v})
    });
  }catch(err){
    clearRun();
    addCard('Connection error','Could not reach the BirthWatch API. Check your internet connection and try again.','#FFD9D6');
    $('say').textContent='Connection error';
    busy=false;$('go').disabled=false;
    return;
  }
  let report=null;
  try{
    const rawText=await res.text();
    report=rawText?JSON.parse(rawText):{};
  }catch(err){
    clearRun();
    addCard('Server error','The inspector returned an unreadable response (HTTP '+res.status+').','#FFD9D6');
    $('say').textContent='Server error (HTTP '+res.status+')';
    busy=false;$('go').disabled=false;
    return;
  }
  try{
    clearRun();
    if(!res.ok){
      const msg=typeof report.detail==='string'?report.detail:'Could not inspect that link (HTTP '+res.status+').';
      addCard('Error',msg,'#FFD9D6');
      $('say').textContent='Inspection error';
      return;
    }
    $('iso-tag').textContent=(report.isolation_mode||'isolated').replaceAll('_',' ');
    $('name').textContent=report.final_url||report.requested_url;
    const s=report.sections||{};
    const chipWrap=(report.sensitive_fields||[]).length?(() => {
      const w=document.createElement('div');w.className='field-chips';
      report.sensitive_fields.forEach(f=>{const c=document.createElement('span');c.className='chip '+f.risk;c.textContent=f.label;w.appendChild(c);});
      return w;
    })():null;
    const redirWrap=(report.redirects||[]).length?(() => {
      const ul=document.createElement('ul');ul.className='redirects-list';
      report.redirects.forEach(r=>{const li=document.createElement('li');const code=r.status_code?'('+r.status_code+')':'(JS/meta)';li.textContent=`Hop ${r.hop} ${code}: ${r.from_url} → ${r.to_url}${r.downgraded_to_http?' [downgraded to HTTP]':''}`;ul.appendChild(li);});
      return ul;
    })():null;
    const rows=[
      ['What is this site?',s.what_is_this_site,'#F1F2F8',null],
      ['What does it ask for?',s.what_does_it_ask_for,(report.sensitive_fields||[]).some(f=>f.risk==='high')?'#FFD9D6':'#F1F2F8',chipWrap],
      ['Where does it send you?',s.where_does_it_send_you,report.downgraded_to_http?'#FFD9D6':'#F1F2F8',redirWrap],
      ['Who is behind it?',s.who_is_behind_it,report.certificate&&report.certificate.valid?'#D5F5DF':'#FFF4CC',null],
      ['Is it known to be bad?',s.is_it_known_bad,report.threat_lists&&report.threat_lists.matched?'#FFD9D6':(report.threat_lists&&report.threat_lists.status==='completed'?'#D5F5DF':'#FFF4CC'),null],
      ['What should you do?',s.what_should_you_do,report.verdict==='SUSPICIOUS'?'#FFD9D6':(report.verdict==='APPROVED'?'#D5F5DF':'#FFF4CC'),null]
    ];
    rows.forEach((row,i)=>later(()=>addCard(row[0],row[1]||'',row[2],row[3]),180*i));
    const reasons=[...(report.strong_signs||[]).map(x=>'Strong sign: '+x),...(report.weak_signs||[]).map(x=>'Note: '+x),...(report.incomplete_checks||[]).map(x=>'Incomplete check: '+x)];
    if(reasons.length){
      later(()=>{
        const ul=document.createElement('ul');ul.className='reasons';
        reasons.slice(0,8).forEach(r=>{const li=document.createElement('li');li.textContent=r;ul.appendChild(li);});
        addCard('Why this verdict?',reasons.length+' finding(s) recorded.','#F4F5FA',ul);
      },180*rows.length);
    }
    if(report.screenshot_data_url){
      later(()=>{
        $('shot-img').src=report.screenshot_data_url;
        $('shot-box').style.display='block';
      },180*(rows.length+1));
    }
    const stampDelay=180*(rows.length+2)+120;
    later(()=>{
      if(calm)return showStamp(report);
      $('ink').setAttribute('fill',report.verdict_color||'#1C1E4A');
      anims.push($('hand').animate([
        {opacity:1,transform:'translate(240px,-420px) rotate(18deg)'},
        {opacity:1,transform:'translate(0,-70px) rotate(-8deg)',offset:.35},
        {opacity:1,transform:'translate(0,-95px) rotate(-10deg)',offset:.45},
        {opacity:1,transform:'translate(0,0) rotate(-9deg)',offset:.55},
        {opacity:1,transform:'translate(0,0) rotate(-9deg)',offset:.68},
        {opacity:1,transform:'translate(240px,-420px) rotate(18deg)'}
      ],{duration:1850,easing:'ease-in-out'}));
      later(()=>{
        showStamp(report);
        const p=$('paper');p.classList.remove('shake');void p.offsetWidth;p.classList.add('shake');
      },1020);
    },stampDelay);
  }catch(err){
    clearRun();
    addCard('Display error','The report loaded, but could not be rendered: '+(err&&err.message?err.message:'unknown error'),'#FFD9D6');
    $('say').textContent='Display error';
  }finally{
    busy=false;$('go').disabled=false;
  }
}
$('go').onclick=()=>inspect($('site').value);
$('site').onkeydown=e=>{if(e.key==='Enter')inspect(e.target.value)};
document.querySelectorAll('[data-v]').forEach(b=>b.onclick=()=>inspect(b.dataset.v));
</script>
</body>
</html>""".replace("__DEMO_FAKE__", demo_fake).replace("__DEMO_CLEAN__", demo_clean)


def render_fake_bank_demo_html() -> str:
    """Harmless fictional bank KYC login fixture for safe judge demos (never submits data)."""
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>SampleBank KYC Verification — Urgent Account Update</title>
<style>
body{margin:0;background:#eef2f7;font:15px system-ui,sans-serif;color:#1b2430;display:flex;justify-content:center;padding:30px 14px}
.card{max-width:410px;width:100%;background:#fff;border:1px solid #cfd8e3;border-radius:12px;padding:22px 24px;box-shadow:0 8px 24px #0001}
.banner{background:#fff3cd;border:1px solid #ffe08a;color:#664d03;padding:8px 12px;border-radius:8px;font-size:12px;margin-bottom:14px}
.urgent{background:#fdecea;border-left:4px solid #c62828;padding:10px 12px;font-size:13px;margin:12px 0;color:#7f1d1d}
h1{font-size:20px;margin:0 0 4px;color:#0b3b75}
label{display:block;font-weight:600;font-size:13px;margin:11px 0 4px}
input{width:100%;padding:9px 10px;border:1px solid #b6c2d1;border-radius:6px;box-sizing:border-box}
button{width:100%;margin-top:16px;padding:11px;background:#0b3b75;color:#fff;border:0;border-radius:6px;font-weight:700;cursor:pointer}
.foot{font-size:11px;color:#5f6b7a;margin-top:14px;text-align:center}
</style>
</head>
<body>
<main class="card">
  <div class="banner">Harmless BirthWatch Demo Fixture — Fictional page for testing only. Do not enter real info.</div>
  <h1>SampleBank Online</h1>
  <p class="urgent"><strong>URGENT:</strong> Your SampleBank account will be suspended within 24 hours unless you verify your KYC immediately.</p>
  <form method="post" action="#" onsubmit="return false" autocomplete="off">
    <label for="uid">Customer Username / ID</label>
    <input id="uid" name="username" type="text" placeholder="Enter user ID" autocomplete="off">
    <label for="pwd">Banking Password</label>
    <input id="pwd" name="password" type="password" placeholder="Enter password" autocomplete="off">
    <label for="otp">One-Time Verification Code (OTP)</label>
    <input id="otp" name="otp" type="text" placeholder="6-digit SMS OTP code" autocomplete="off">
    <label for="card">Debit / Credit Card Number</label>
    <input id="card" name="card_number" type="text" placeholder="XXXX XXXX XXXX XXXX" autocomplete="off">
    <label for="cvv">Card CVV</label>
    <input id="cvv" name="cvv" type="password" placeholder="3-digit CVV" autocomplete="off">
    <button type="submit">Verify KYC Now</button>
  </form>
  <p class="foot">Fictional demo hosted by BirthWatch to demonstrate a reliable SUSPICIOUS result safely. Form submission is disabled.</p>
</main>
</body>
</html>"""


def render_clean_library_demo_html() -> str:
    """Harmless informational page with zero forms or tracking."""
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Oakwood Community Library — Hours &amp; Reading Rooms</title>
<style>
body{margin:0;background:#f7f8f6;color:#223029;font:16px/1.6 system-ui,sans-serif;padding:36px 18px}
main{max-width:640px;margin:auto;background:#fff;border:1px solid #d5dfd8;border-radius:12px;padding:28px 30px}
h1{margin:0 0 8px;color:#1b5e3c}
ul{padding-left:20px}
.note{font-size:13px;color:#4f6357;margin-top:20px;border-top:1px solid #e3eae5;padding-top:12px}
</style>
</head>
<body>
<main>
  <h1>Oakwood Community Library</h1>
  <p>Welcome to our public neighborhood reading room. No account or login is required to browse opening hours or event schedules.</p>
  <h2>Opening Hours</h2>
  <ul>
    <li>Monday – Friday: 9:00 AM – 7:00 PM</li>
    <li>Saturday: 10:00 AM – 5:00 PM</li>
    <li>Sunday: Closed</li>
  </ul>
  <p class="note">Harmless informational sample page hosted by BirthWatch.</p>
</main>
</body>
</html>"""


def _format_inline_md(escaped_line: str) -> str:
    """Apply minimal safe inline Markdown formatting to already HTML-escaped text."""
    # Inline code
    line = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped_line)
    # Bold
    line = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", line)
    # Safe http/https/relative links only
    line = re.sub(
        r"\[([^\]]+)\]\(((?:https?://|/)[^)\s]+)\)",
        r'<a href="\2" rel="noopener noreferrer">\1</a>',
        line,
    )
    return line


def render_readme_html(markdown_text: str) -> str:
    """Safely render README.md as clean HTML (escapes all raw HTML before formatting)."""
    lines = markdown_text.splitlines()
    out: list[str] = []
    in_code = False
    in_list = False

    def close_list() -> None:
        nonlocal in_list
        if in_list:
            out.append("</ul>")
            in_list = False

    for raw in lines:
        if raw.startswith("```"):
            close_list()
            if not in_code:
                out.append("<pre><code>")
                in_code = True
            else:
                out.append("</code></pre>")
                in_code = False
            continue
        if in_code:
            out.append(html.escape(raw))
            continue

        stripped = raw.strip()
        if not stripped:
            close_list()
            continue

        if stripped.startswith("![") and "](" in stripped and stripped.endswith(")"):
            # Skip external README badges on the strict-CSP in-app viewer (they render on GitHub).
            continue
        escaped = html.escape(raw)
        if stripped.startswith("# "):
            close_list()
            out.append(f"<h1>{_format_inline_md(escaped[2:].strip())}</h1>")
        elif stripped.startswith("## "):
            close_list()
            out.append(f"<h2>{_format_inline_md(escaped[3:].strip())}</h2>")
        elif stripped.startswith("### "):
            close_list()
            out.append(f"<h3>{_format_inline_md(escaped[4:].strip())}</h3>")
        elif stripped.startswith("- "):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{_format_inline_md(html.escape(stripped[2:].strip()))}</li>")
        elif stripped.startswith("> "):
            close_list()
            out.append(f"<blockquote>{_format_inline_md(html.escape(stripped[2:].strip()))}</blockquote>")
        elif stripped.startswith("|") and stripped.endswith("|"):
            close_list()
            out.append(f"<div class='tbl-row'>{_format_inline_md(escaped)}</div>")
        else:
            close_list()
            out.append(f"<p>{_format_inline_md(escaped)}</p>")

    close_list()
    if in_code:
        out.append("</code></pre>")

    body = "\n".join(out)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BirthWatch — README</title>
<link href="https://fonts.googleapis.com/css2?family=Bungee&family=Courier+Prime:wght@700&family=Nunito:wght@700;800&display=swap" rel="stylesheet">
<style>
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;background:#14A39A;background-image:radial-gradient(#ffffff33 2px,transparent 2px);background-size:26px 26px;font:700 15px/1.6 Nunito,system-ui,sans-serif;color:#1C1E4A;padding:24px 16px 48px}}
.nav{{max-width:780px;margin:0 auto 14px;display:flex;justify-content:space-between;align-items:center;gap:10px}}
.nav a{{background:#FFD23F;color:#1C1E4A;border:2.5px solid #1C1E4A;border-radius:99px;padding:6px 14px;text-decoration:none;font:800 13px Nunito,sans-serif;box-shadow:3px 3px 0 #1C1E4A}}
.nav a.raw{{background:#FFFDF6}}
article{{max-width:780px;margin:auto;background:#FFFDF6;border:3px solid #1C1E4A;border-radius:14px;padding:26px 28px;box-shadow:8px 10px 0 #0004}}
h1,h2,h3{{font-family:Bungee,system-ui;font-weight:400;margin:20px 0 8px}}
h1{{margin-top:0;font-size:26px;border-bottom:3px dashed #1C1E4A;padding-bottom:8px}}
h2{{font-size:18px}}
h3{{font-size:15px}}
code{{font-family:'Courier Prime',monospace;background:#ECEEF5;padding:1px 5px;border-radius:4px;font-size:13px}}
pre{{background:#1C1E4A;color:#FFFDF6;padding:14px 16px;border-radius:10px;overflow-x:auto;font:700 13px/1.45 'Courier Prime',monospace}}
pre code{{background:transparent;color:inherit;padding:0}}
ul{{padding-left:22px}}
blockquote{{margin:10px 0;padding:8px 14px;border-left:4px solid #14A39A;background:#EEF9F8;border-radius:6px}}
.tbl-row{{font:700 12px 'Courier Prime',monospace;background:#F4F5FA;padding:4px 8px;border-bottom:1px solid #D5DAE8;overflow-wrap:anywhere}}
a{{color:#1D4ED8}}
</style>
</head>
<body>
<nav class="nav">
  <a href="/">← Back to BirthWatch Desk</a>
  <a class="raw" href="/README.md">Raw Markdown</a>
</nav>
<article>{body}</article>
</body>
</html>"""
