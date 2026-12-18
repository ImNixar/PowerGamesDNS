package web

import (
	"net/http"

	"github.com/ImNixar/PowerGamesDNS/internal/httpx"
)

// Self-contained neutral landing page at / (leaks zero admin/API/login paths).
const landingPageHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PowerGamesDNS Edge Node</title>
<style>
  html,body{margin:0;padding:0;height:100%;background:#050811;color:#7df9ff;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;overflow:hidden}
  canvas{position:fixed;inset:0;width:100%;height:100%;opacity:.28}
  .wrap{position:relative;z-index:1;height:100%;display:flex;align-items:center;justify-content:center;text-align:center;padding:24px}
  .card{border:1px solid rgba(125,249,255,.2);background:rgba(8,13,26,.78);padding:28px 36px;border-radius:14px;box-shadow:0 0 40px rgba(0,240,255,.08);backdrop-filter:blur(6px)}
  h1{margin:0 0 8px;font-size:1.25rem;letter-spacing:.12em;color:#e2f8ff}
  p{margin:0;font-size:.85rem;color:#7a93b8}
  .dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#10b981;margin-right:8px;box-shadow:0 0 10px #10b981}
</style>
</head>
<body>
<canvas id="mx" aria-hidden="true"></canvas>
<div class="wrap">
  <div class="card">
    <h1><span class="dot"></span>POWERGAMESDNS EDGE</h1>
    <p>Low-Latency Resolver &amp; Relay Node Operational</p>
  </div>
</div>
<noscript><style>canvas{display:none}</style></noscript>
<script>
(function(){
  if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  var c=document.getElementById('mx'),x=c.getContext('2d');
  function resize(){c.width=innerWidth;c.height=innerHeight;}
  resize(); addEventListener('resize',resize);
  var cols=Math.floor(innerWidth/18),drops=Array(cols).fill(1),chars='01POWERGAMESDNS';
  setInterval(function(){
    x.fillStyle='rgba(5,8,17,0.12)'; x.fillRect(0,0,c.width,c.height);
    x.fillStyle='#00f0ff'; x.font='14px monospace';
    for(var i=0;i<drops.length;i++){
      var ch=chars[Math.floor(Math.random()*chars.length)];
      x.fillText(ch,i*18,drops[i]*18);
      if(drops[i]*18>c.height && Math.random()>0.975) drops[i]=0;
      drops[i]++;
    }
  },60);
})();
</script>
</body>
</html>`

func serveLandingPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(landingPageHTML))
	}
}
