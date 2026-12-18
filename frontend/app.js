const $=id=>document.getElementById(id)
let permissions=null
function allowed(id){return id==="base"||!permissions||permissions[source]?.includes(id)}
let token="", state, busy=false, central=false, currentUser="", rights={}
const labels={input:"↙ Entrada",output:"↗ Salida",listen:"En escucha",unknown:"Sin clasificar"}
async function api(op,rule,credentials={}){
 const response=await fetch("/api",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({op,rule,source:source||undefined,...credentials})})
 if(response.status===401 && token){token="";location.reload();throw Error("Sesión finalizada")}
 if(response.status===403)throw Error((await response.json()).error||"No tienes permiso para esta operación.")
 const data=await response.json()
 if(data.auditWarning)window.alert(data.auditWarning)
 if(data.error)throw Error(data.error)
 return data
}
const sections=["Resumen","Conexiones","Aplicaciones","Docker","Incus","Interfaces","Puertos","Cortafuegos","Auditoría","Histórico","Accesos","Módulos",...extensions.map(m=>m.title)]
let view=0,source="",selected=null,detail=null,filterApp=""
function el(tag,text){
 const node=document.createElement(tag)
 if(text!==undefined)node.textContent=text
 return node
}
function button(text,action){
 const b=el("button",text)
 b.type="button";b.onclick=action
 return b
}
function timeOf(t){return new Date(t*1000).toLocaleString("es-ES")}
function change(i){
 view=i;selected=null;detail=null;filterApp=""
 $("search").value=$("sense").value=$("iface").value=""
 render()
}
const compact=matchMedia("(max-width:900px)")
const iconPaths=[
 "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
 "M3 7h18l-4-4M21 17H3l4 4",
 "M3 4h18v13H3z M3 8h18M8 21h8M12 17v4",
 "M3 7l9-5 9 5v10l-9 5-9-5z M3 7l9 5 9-5M12 12v10",
 "M3 7l9-5 9 5-9 5z M3 12l9 5 9-5M3 17l9 5 9-5",
 "M9 3h6v6H9z M12 9v4M5 16v-3h14v3M2 16h6v5H2zM16 16h6v5h-6z",
 "M7 3v5M17 3v5M4 8h16v3a8 8 0 0 1-16 0zM12 19v3",
 "M12 2l9 4v5q0 7-9 11Q3 18 3 11V6z M8 12l3 3 5-6",
 "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6M7 10l2 2 4-4",
 "M3 11a9 9 0 1 1 2 7M3 5v6h6M12 7v5l4 2",
 "M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21a8 7 0 0 1 16 0"
]
function setNavigation(open){
 const toggle=$("menuToggle")
 $("nav").hidden=!open
 $("shade").hidden=!(open&&compact.matches)
 document.querySelector("main").inert=open&&compact.matches
 toggle.setAttribute("aria-expanded",String(open))
 toggle.title=open?"Contraer menú":"Expandir menú"
 toggle.setAttribute("aria-label",toggle.title)
 if(state&&!view)requestAnimationFrame(()=>{if(state&&!view)plot()})
}
function restoreNavigation(){
 let expanded=true
 try{expanded=localStorage.getItem("netguard.menu")!=="closed"}catch{}
 setNavigation(!compact.matches&&expanded)
}
$("menuToggle").onclick=()=>{
 const open=$("nav").hidden
 setNavigation(open)
 if(!compact.matches){
  try{localStorage.setItem("netguard.menu",open?"open":"closed")}catch{}
 }
}
function closeNavigation(){
 setNavigation(false)
 $("menuToggle").focus()
}
$("shade").onclick=closeNavigation
document.addEventListener("keydown",e=>{
 if(e.key==="Escape"&&!$("nav").hidden&&!$("sim").open)closeNavigation()
})
compact.addEventListener("change",()=>{if(!$("menuToggle").hidden)restoreNavigation()})
new ResizeObserver(([entry])=>{
 document.body.style.setProperty("--top",entry.target.offsetHeight+"px")
}).observe(document.querySelector("header"))
sections.forEach((v,i)=>{
 const item=button(v,()=>{
  if(compact.matches)closeNavigation()
  change(i)
  window.scrollTo(0,0)
 })
 const svg=document.createElementNS("http://www.w3.org/2000/svg","svg")
 for(const [key,value] of Object.entries({width:18,height:18,viewBox:"0 0 24 24",stroke:"currentColor","stroke-width":1.7,"stroke-linejoin":"round","stroke-linecap":"round",fill:"none","aria-hidden":true}))svg.setAttribute(key,value)
 const path=document.createElementNS(svg.namespaceURI,"path")
 path.setAttribute("d",iconPaths[i]||"M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 17h7 M17.5 14v7")
 svg.append(path)
 item.prepend(svg)
 $("nav").append(item)
})
$("review").onclick=()=>change(8)
function tableBlock(title,headers,rows,empty="Sin registros en esta muestra",root=$("content")){
 const card=el("article"),top=el("div"),scroll=el("div"),table=el("table")
 top.className="line";scroll.className="scroll"
 top.append(el("h2",title),el("small",rows.length+" REGISTROS"))
 card.append(top)
 if(!rows.length)card.append(el("p",empty))
 else{
  const header=table.createTHead().insertRow()
  for(const name of headers)header.append(el("th",name))
  const body=table.createTBody()
  for(const row of rows){
   const tr=body.insertRow()
   for(const v of row){
    const c=tr.insertCell()
    if(v instanceof Node)c.append(v)
    else c.textContent=v??"—"
   }
  }
  scroll.append(table);card.append(scroll)
 }
 root.append(card)
 return card
}
function plot(){
 const data=state.history.slice(0,60).reverse()
 const canvas=$("graph"),width=canvas.clientWidth||480,h=148
 canvas.width=width*2;canvas.height=h*2
 const ctx=canvas.getContext("2d")
 ctx.scale(2,2)
 const max=Math.max(1,...data.map(r=>r[2]+r[3]))
 for(let j=0;j<=4;j++){
  const y=10+j*31
  ctx.fillStyle="#e0e9ed";ctx.fillRect(30,y,width-30,1)
  ctx.fillStyle="#607786";ctx.fillText(Math.round(max*(4-j)/4),0,y+3)
 }
 const step=(width-32)/Math.max(data.length,12)
 data.forEach((r,i)=>{
  let bottom=134
  for(const k of [2,3]){
   const height=124*r[k]/max
   ctx.fillStyle=k===2?"#087b70":"#6387d7"
   ctx.fillRect(32+i*step,bottom-height,step*.76,height)
   bottom-=height
  }
 })
 $("graphText").textContent="Verde · entradas    /    Azul · salidas    /    "+data.length+" muestras desde "+(data.length?timeOf(data[0][1]):"ahora")
}
function showApp(name,scope){
 change(1);filterApp=scope||"";$("search").value=name;render()
}
function render(){
 if(!state)return
 const d=state.inventory,rows=state.rows,windows=state.source==="Windows"
 $("source").hidden=!central&&!state.windows
 $("source").parentElement.classList.toggle("fleet",central)
 $("clear").hidden=central&&state.role!=="operador"
 $("identity").hidden=!central
 if(central)$("identity").textContent=currentUser+" · "+state.role
 $("page").textContent=view?sections[view]:"Actividad de red"
 $("machine").textContent="NETGUARD 0.6.0 RC   /   "+d.name
 $("mode").textContent=windows?"WINDOWS · SOLO LECTURA":state.demo?"LABORATORIO · DATOS FICTICIOS":state.enabled?"LINUX · CONTROL ACTIVO":"LINUX · OBSERVACIÓN"
 if(central)$("mode").textContent=source+" · "+(state.demo?"SIMULACIÓN":state.enabled?"CONTROL ACTIVO":"SOLO LECTURA")
 $("stamp").textContent="Última lectura · "+timeOf(state.stamp)+"   /   "+rows.length+" de "+state.total+" sockets   /   Actualización cada 5 s"
 $("warnings").textContent=state.warnings.join(" · ")
 $("ai").disabled=!state.ai
 $("ai").title=state.ai?"Solo se envían cuatro recuentos":"Falta OPENAI_API_KEY"
 $("active").hidden=!state.active
 if(state.active)$("details").textContent=(state.demo?"Simulada · ":"Activa · ")+state.active.label+" · "+state.active.seconds+" s"
 for(const [i,b] of [...$("nav").children].entries())b.setAttribute("aria-current",String(view===i))
 for(const [index,key] of [[7,"firewall"],[9,"history"],[10,"audit"]])$("nav").children[index].hidden=!allowed(key)
 extensions.forEach((m,i)=>{$("nav").children[12+i].hidden=!enabledModule(m.id)||!allowed(m.permission||m.id)})
 $("keep").hidden=!state.active?.trial
 if(state.active?.trial){
  const ticket=state.active.trial
  $("details").textContent+=" · Pendiente de confirmar acceso"
  $("keep").onclick=async()=>{
   try{await api("confirm",undefined,{ticket});await refresh()}catch(e){$("error").textContent=e.message}
  }
 }
 $("stats").hidden=view>1
 $("overview").hidden=view!==0
 $("filters").hidden=view>1
 $("stats").replaceChildren()
 for(const [k,v] of Object.entries(labels)){
  const box=button(v,()=>{change(1);$("sense").value=k;render()})
  box.append(el("b",rows.filter(r=>r.direction===k).length))
  $("stats").append(box)
 }
 const old=$("iface").value
 const names=[...new Set(rows.map(r=>r.interface))].sort()
 if($("iface").dataset.names!==JSON.stringify(names)){
  $("iface").replaceChildren(new Option("Todas las interfaces",""),...names.map(n=>new Option(n,n)))
  $("iface").dataset.names=JSON.stringify(names)
  if(names.includes(old))$("iface").value=old
 }
 const root=$("content")
 const scrolls=[...root.querySelectorAll(".scroll")].map(n=>[n.scrollLeft,n.scrollTop])
 if(view>=11 && root.dataset.module===String(view) && root.dataset.origin===source && (view===11||extensions[view-12]?.stable))return
 root.dataset.module=String(view)
 root.dataset.origin=source
 root.replaceChildren()
 const alerts=state.alerts.concat(state.events.filter(e=>e[2].startsWith("Cambio de IP")).map(e=>[timeOf(e[0]),e[1],e[2]]))
 if(view===11)modulePicker(root)
 if(view>=12)extensions[view-12].show(root,alerts)
 if(view===0){
  plot()
  $("findings").replaceChildren(...alerts.slice(0,3).map(a=>el("p",a.join(" · "))))
  if(!alerts.length)$("findings").append(el("p",windows?"Sin cambios de IP registrados. Las reglas Linux se revisan en el laboratorio.":"Sin avisos en las fuentes disponibles."))
 }
 if(view<=1){
  const q=$("search").value.trim().toLowerCase()
  const filtered=rows.filter(r=>(!filterApp||r.scope.replace(/^\//,'')===filterApp.replace(/^\//,''))&&(!$("sense").value||r.direction===$("sense").value)&&(!$("iface").value||r.interface===$("iface").value)&&Object.values(r).join(" ").toLowerCase().includes(q))
  const card=tableBlock("Sockets"+(filterApp?" · "+filterApp:""),["Aplicación","Sentido","Interfaz","Local","Remoto","Estado",""],filtered.map(r=>{
   const name=el("b",r.app)
   name.append(el("span",r.scope+" · "+r.proto.toUpperCase()+" · PID "+(r.pid||"—")))
   return [name,labels[r.direction],r.interface,r.local,r.remote,r.state,button(r.protected?"Protegido":r.management?"Revisar":"Simular",()=>openRule(r))]
  }))
  card.firstChild.append(button("Nueva simulación",()=>openRule()))
  card.append(el("p","Sentido TCP estimado por puerto de escucha. UDP sin clasificar. Interfaz inferida por dirección local. Las conexiones breves pueden no aparecer."))
 }
 if(view===2){
  const apps=new Map()
  for(const r of rows){
   const key=JSON.stringify([r.app,r.pid,r.scope,r.target])
   if(!apps.has(key))apps.set(key,[r.app,r.pid,r.service||state.targets[r.target],r.scope,0,0,0,0,button("Ver",()=>showApp(r.app,r.scope))])
   apps.get(key)[4+Object.keys(labels).indexOf(r.direction)]++
  }
  tableBlock("Procesos y servicios",["Proceso","PID","Servicio / ámbito","Entorno","Entradas","Salidas","Escuchas","Otros",""],[...apps.values()])
 }
 if(view===3){
  tableBlock("Contenedores",["Nombre","Estado","Redes","Sockets",""],d.docker.map(r=>[...r,rows.filter(x=>x.scope===r[0]||x.scope==="/"+r[0]).length,button("Ver sockets",()=>showApp("",r[0]))]),"Sin datos de Docker Linux")
  tableBlock("Redes Docker",["Origen","Nombre","Tipo","Ámbito"],d.networks.filter(r=>r[0]==="Docker"))
 }
 if(view===4){
  tableBlock("Instancias",["Nombre","Tipo","Estado","Direcciones"],d.instances,"Sin instancias detectadas o sin acceso al servicio local")
  tableBlock("Redes Incus",["Origen","Nombre","Tipo","Estado"],d.networks.filter(r=>r[0]==="Incus"))
 }
 if(view===5)tableBlock("Direcciones locales",["Interfaz","Clasificación estimada","Dirección","Estado"],d.interfaces)
 if(view===6){
  tableBlock("Publicaciones de Docker",["Contenedor","Dirección host","Puerto host","Puerto interno"],d.published)
  tableBlock("Escuchas TCP y enlaces UDP",["Proceso","Ámbito","Protocolo","Dirección","Interfaz"],rows.filter(r=>r.direction==="listen"||r.proto==="udp").map(r=>[r.app,r.scope,r.proto,r.local,r.interface])).append(el("p","Una publicación o escucha no confirma acceso desde Internet."))
 }
 if(view===7){
  for(const [name,list] of [["UFW",d.ufw],["nftables",d.nft]]){
   const card=el("article")
   card.append(el("h2",name+" · solo lectura"),el("pre",list.join("\n")||"Sin datos disponibles"))
   root.append(card)
  }
 }
 if(view===8)tableBlock("Revisión manual",["Aviso / fecha","Origen","Detalle"],alerts,"Sin avisos en los datos disponibles").append(el("p","Se comparan destinos explícitos UFW con direcciones locales, publicaciones generales Docker y cambios de IP entre muestras. No se corrigen reglas."))
 if(view===9){
  if(selected!==null&&detail)tableBlock("Detalle · "+timeOf(selected),["Proceso","Ámbito","Protocolo","Local","Remoto","Sentido"],detail.map(r=>[...r.slice(0,5),labels[r[5]]]))
  tableBlock("Muestras · hasta 250 sockets por detalle",["Hora","Entradas","Salidas","Escuchas","Otros",""],state.history.map(([id,t,...r])=>[timeOf(t),...r,button("Detalle",async()=>{
   try{const before=source;const data=await api("detail",undefined,{id});if(before===source){detail=data.rows;selected=t;render();root.scrollIntoView()}}catch(e){$("error").textContent=e.message}
  })]))
 }
 if(view===10)tableBlock("Accesos y operaciones",["Hora","Origen","Evento"],state.events.map(([t,...r])=>[timeOf(t),...r]))
 ;[...root.querySelectorAll(".scroll")].forEach((n,i)=>{if(scrolls[i])n.scrollTo(...scrolls[i])})
}

async function refresh(){
 if(busy||!token)return
 busy=true
 const before=source
 try{
  const result=await api("state")
  if(source!==before)return
  state=result
  source=result.source
  $("source").value=source
  $("panel").hidden=$("exit").hidden=false
  if($("menuToggle").hidden){$("menuToggle").hidden=false;restoreNavigation()}
  render()
  $("error").textContent=""
 }catch(e){$("error").textContent=e.message;$("mode").textContent="DATOS SIN ACTUALIZAR";$("exit").hidden=false}
 finally{busy=false;if(before&&before!==source)refresh()}
}
$("source").onchange=()=>{
 $("sim").close()
 resetImpact()
 source=$("source").value
 if(central)$("identity").textContent=currentUser+" · "+rights[source]
 $("summary").textContent=""
 $("page").textContent="Conectando…"
 $("content").removeAttribute("data-module");state=null;view=0;selected=null;detail=null;filterApp=""
 $("content").replaceChildren(el("p","Leyendo datos de "+source+"…"))
 for(const id of ["overview","stats","filters","active"])$(id).hidden=true
 for(const id of ["stamp","warnings","machine","mode"])$(id).textContent=""
 $("search").value=$("sense").value=$("iface").value=""
 $("ai").disabled=true
 refresh()
}
for(const id of ["search","sense","iface"])$(id).oninput=()=>{filterApp="";render()}
function resetImpact(){
 $("matches").replaceChildren();$("impact").textContent="";$("apply").hidden=true
 $("portlabel").textContent=$("direction").value==="input"?"Puerto local de destino":"Puerto remoto de destino"
}
function openRule(r){
 if(!allowed('firewall')){$('error').textContent='Sin permiso de cortafuegos.';return}
 $("target").replaceChildren(...Object.entries(state.targets).map(([v,t])=>new Option(t,v)))
 $("target").value=r?.target||"host"
 $("direction").value=r?.direction==="output"?"output":"input"
 $("ip").value=r?.ip||""
 $("port").value=r?(r.direction==="output"?r.rp:r.lp):""
 $("proto").value=r?.proto||"both"
 resetImpact()
 $("sim").showModal()
}
$("rule").oninput=resetImpact
$("close").onclick=()=>$("sim").close()
function ruleValues(){
 return Object.fromEntries(["target","direction","ip","port","proto"].map(k=>[k,$(k).value.trim()]))
}
$("rule").onsubmit=async e=>{
 e.preventDefault()
 resetImpact()
 const origin=source,rule=ruleValues()
 if(rule.target==="host"&&!rule.ip&&!rule.port){$("impact").textContent="Indica IP, puerto o un ámbito específico.";return}
 try{
  const p=await api("preview",rule)
  if(source!==origin||!state||JSON.stringify(rule)!==JSON.stringify(ruleValues()))return
  $("impact").textContent=(p.total-p.protected)+" coincidencias posibles · "+p.protected+" protegidas. "+(p.management?"Posible conexión de gestión sin excepción garantizada. Activación deshabilitada. ":"")+(p.partial?"Muestra parcial. ":"")+"Estimación sobre sockets visibles. No se ha aplicado ningún cambio."
  tableBlock("Impacto estimado",["Proceso","Local","Remoto","Resultado"],p.matches,"Sin coincidencias en esta muestra",$("matches"))
  $("apply").hidden=!state.enabled||!!state.active||!!p.protected||!!p.management||[22,8940,8941,41641].includes(Number(rule.port))
  const guard=central||enabledModule("guard")
  $("apply").textContent=guard?"Prueba con confirmación · 60 s":state.demo?"Marcar simulación · 5 min":"Activar bloqueo · 5 min"
  $("apply").onclick=async()=>{
   if(source!==origin||!state||JSON.stringify(rule)!==JSON.stringify(ruleValues()))return
   if(!confirm((state.demo?"Simular":"Aplicar")+(guard?" con retirada en 60 s si no confirmas y máximo de 5 min en ":" durante 5 minutos en ")+state.targets[rule.target]+" · "+labels[rule.direction]+" · "+rule.proto+" · "+(rule.ip||"todas las IP")+" · "+(rule.port||"todos los puertos")+"?"))return
   try{await api("apply",rule,{guard});$("sim").close();await refresh()}catch(e){$("impact").textContent=e.message}
  }
 }catch(e){$("impact").textContent=e.message}
}
$("clear").onclick=async()=>{try{await api("clear");await refresh()}catch(e){$("error").textContent=e.message}}
setInterval(()=>{if(!document.hidden)refresh()},5000)
document.addEventListener("visibilitychange",()=>{if(!document.hidden)refresh()})
window.addEventListener("resize",()=>{if(state&&!view)plot()})

let setup=false,lastActivity=0
async function init(){
 try{
  const res=await fetch("/status")
  if(!res.ok)throw Error()
  const info=await res.json()
  setup=info.setup
  central=!!info.central
  $("factor").hidden=!central
  $("join").hidden=!info.managed
  $("otp").required=central&&!info.managed
  $("context").textContent=info.demo?"NETGUARD 0.6.0 RC  /  ACCESO LOCAL":"NETGUARD 0.6.0 RC  /  ADMINISTRACIÓN"
  if(central)$("context").textContent="NETGUARD 0.6.0 RC  /  PANEL CENTRAL"
  $("title").textContent=setup?"Crear administrador":"Iniciar sesión"
  $("intro").textContent=setup?"Elige un usuario de 3 a 48 caracteres y una contraseña de 15 a 128. Usa una contraseña exclusiva para esta demo.":"La sesión caduca tras 15 minutos de inactividad."
  $("repeat").hidden=!setup
  $("confirmKey").required=setup
  $("key").autocomplete=setup?"new-password":"current-password"
  $("key").minLength=setup?15:1
  $("enter").textContent=setup?"Crear cuenta":"Entrar"
  $("login").hidden=false
 }catch{$("error").textContent="No se pudo consultar el servicio de acceso."}
}
$("login").onsubmit=async e=>{
 e.preventDefault()
 if(setup&&$("key").value!==$("confirmKey").value){$("feedback").textContent="Las contraseñas no coinciden.";return}
 $("enter").disabled=true
 try{
  const joining=$("invite").value!==""
  const reset=$("resetCode").value
  if(reset){
   if(joining)throw Error("Usa solo un código de recuperación.")
   await api("reset",undefined,{user:$("user").value,password:$("key").value,otp:$("otp").value,reset})
   for(const id of ["otp","resetCode","key"])$(id).value=""
   $("join").open=false
   $("feedback").textContent="Contraseña cambiada. Inicia sesión con un código nuevo si usas autenticador."
   return
  }
  const data=await api(joining?"redeem":setup?"setup":"login",undefined,{user:$("user").value,password:$("key").value,otp:$("otp").value,invite:$("invite").value,pair:$("pair").value,secret:$("secret").textContent})
  for(const id of ["otp","invite","pair"])$(id).value=""
  $("secret").textContent=""
  $("join").open=false
  if(joining){$("key").value="";$("feedback").textContent="Cuenta creada. Con autenticador, espera al siguiente código. Inicia sesión para solicitar autorización del navegador.";return}
  $("team").hidden=!["founder","admin"].includes(data.profile)
  $("team").dataset.role=data.profile||""
  $("key").value=$("confirmKey").value=""
  if(setup){await init();$("feedback").textContent="Cuenta creada. Inicia sesión.";$("key").focus();return}
  token=data.session
  if(data.profile){
   $("account").hidden=false
   setInterval(()=>{if(token)loadAlerts()},30000)
  }
  if(central){
   currentUser=data.user
   permissions=data.modules||null
   rights=data.servers
   const names=Object.keys(rights)
   source=names[0]
   if(data.profile)loadAlerts()
   $("source").replaceChildren(...names.map(name=>new Option(name,name)))
   $("serverLabel").hidden=false
   $("source").setAttribute("aria-label","Servidor")
   $("source").hidden=false
   $("panel").hidden=false
   $("page").textContent="Conectando…"
   $("ai").hidden=true
   $("identity").hidden=false
   $("identity").textContent=currentUser+" · "+rights[source]
   for(const id of ["overview","stats","filters","active"])$(id).hidden=true
  }
  $("feedback").textContent=""
  $("login").hidden=true
  $("exit").hidden=false
  await refresh()
 }catch(err){$("feedback").textContent=err.message}
 finally{$("otp").value="";$("enter").disabled=false}
}
$("exit").onclick=async()=>{
 try{await api("logout")}finally{token="";location.reload()}
}
for(const event of ["pointerdown","keydown","wheel"]){
 document.addEventListener(event,e=>{
  if(token&&e.isTrusted&&Date.now()-lastActivity>30000){
   lastActivity=Date.now()
   api("activity").catch(()=>{})
  }
 })
}
init()
$("ai").onclick=async()=>{
 if(!confirm("¿Enviar cuatro recuentos a OpenAI? La API puede tener coste."))return
 $("summary").textContent="Consultando…"
 const scope=source;try{const result=await api("summary");if(scope===source)$("summary").textContent=result.summary}catch(e){$("summary").textContent=e.message}
}

$("generate").onclick=()=>{
 if(!$("invite").value){$("feedback").textContent="Introduce primero la invitación.";return}
 $("secret").textContent=Array.from(crypto.getRandomValues(new Uint8Array(32)),n=>"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[n%32]).join("")
}
$("dismiss").onclick=()=>$("members").close()
$("members").onclose=()=>{$("notice").textContent="";$("roster").replaceChildren()}
async function manage(action,params={}){
 const notice=$("notice")
 notice.textContent=""
 try{
  const result=await api("manage",undefined,{action,...params})
  if(result.reset){
   notice.textContent="Entrega en privado al titular. Un uso en navegador autorizado, diez minutos. "+result.reset
   return
  }
  if(result.invite){
   notice.textContent="Copia y entrega en privado. Caduca en 30 minutos. "+result.invite
   return
  }
  if(action!=="list")return manage("list")
  const root=$("roster")
  root.replaceChildren()
  const u=result.update
  root.append(el("p",u?((u.available?"Actualización disponible · ":"Última versión estable · ")+u.tag+" · Consulta "+timeOf(u.checked)):"Sin consulta de versiones confirmada."))
  const name=el("input"),role=el("select"),mfa=el("input"),label=el("label","Exigir doble factor")
  name.placeholder="Nombre de usuario"
  role.add(new Option("Usuario","user"))
  if($("team").dataset.role==="founder")role.add(new Option("Administrador","admin"))
  mfa.type="checkbox";mfa.checked=true;label.append(mfa)
  role.onchange=()=>{mfa.disabled=role.value==="admin";if(mfa.disabled)mfa.checked=true}
  root.append(name,role,label,el("p","El acceso básico incluye el inventario de red. Marca servidores y permisos adicionales."))
  const fields=[]
  const titles={energy:"Energía",audit:"Auditoría",history:"Histórico",firewall:"Cortafuegos",route:"Ruta",certificates:"Certificados"}
  for(const node of result.nodes){
   const box=el("fieldset")
   for(const id of ["base",...result.modules]){
    const field=el("input"),text=el("label",id==="base"?node:titles[id])
    field.type="checkbox";text.prepend(field);box.append(text);fields.push({node,id,field})
   }
   root.append(box)
  }
  const grants=()=>Object.fromEntries(result.nodes.filter(n=>fields.some(f=>f.node===n&&f.id==="base"&&f.field.checked))
   .map(n=>[n,fields.filter(f=>f.node===n&&f.id!=="base"&&f.field.checked).map(f=>f.id)]))
  root.append(button("Invitar",()=>manage("invite",{name:name.value,role:role.value,mfa:mfa.checked,grants:grants()})),
   button("Cancelar invitación",()=>manage("cancel",{name:name.value})))
  for(const [user,type,raw] of result.users){
   const item=el("p",user+" · "+({founder:"Fundador",admin:"Administrador",user:"Usuario"})[type]+" ")
   if(type==="user")item.append(button("Editar permisos",()=>{
    const g=JSON.parse(raw)
    name.value=user;role.value="user";role.onchange()
    for(const f of fields)f.field.checked=Object.hasOwn(g,f.node)&&(f.id==="base"||g[f.node].includes(f.id))
    $("members").scrollTop=0
   }),button("Guardar selección para "+user,()=>{
    if(name.value===user&&confirm("¿Sustituir permisos de "+user+"?"))manage("grants",{name:user,grants:grants()})
   }))
   if(type==="user"||(type==="admin"&&$("team").dataset.role==="founder"))
    item.append(button("Iniciar recuperación",()=>{if(confirm("¿Generar código para "+user+"?"))manage("reset",{name:user})}))
   if(type!=="founder")item.append(button("Eliminar",()=>{if(confirm("¿Eliminar "+user+"?"))manage("remove",{name:user})}))
   root.append(item)
  }
  root.append(el("h3","Dispositivos · coteja la referencia con el usuario"))
  for(const [id,user,approved] of result.devices){
   const item=el("p",user+" · "+id+" · "+(approved?"Autorizado":"Pendiente"))
   if(!approved)item.append(button("Aprobar",()=>{if(confirm("¿Referencia verificada "+id+"?"))manage("approve",{id,name:user})}))
   item.append(button("Retirar",()=>{if(confirm("¿Retirar "+id+"?"))manage("forget",{id,name:user})}))
   root.append(item)
  }
 }catch(e){notice.textContent=e.message}
}
$("team").onclick=()=>{$("members").showModal();manage("list")}

const eventNames={enrolled:"Alta",login:"Inicio de sesión",login_failed:"Intento de acceso fallido",
 pending:"Nuevo navegador pendiente",approved:"Navegador autorizado",forgotten:"Navegador retirado",
 recovered:"Recuperación del fundador",reset_requested:"Recuperación solicitada",
 password_reset:"Contraseña restablecida",password_changed:"Contraseña cambiada"}
let lastAlert=0
async function loadAlerts(seen=0){
 try{
  const {notices}=await api("alerts",undefined,{seen})
  lastAlert=notices[0]?.[0]||0
  const count=notices.filter(row=>!row[3]).length
  $("account").textContent=count?"Cuenta · "+count+" avisos":"Cuenta"
  $("alerts").replaceChildren(...notices.map(([,event,stamp,read])=>
   el("p",(read?"":"● ")+new Date(stamp*1000).toLocaleString()+" · "+(eventNames[event]||"Actividad"))))
 }catch{$("account").textContent="Cuenta · avisos no disponibles"}
}
$("readAlerts").onclick=()=>loadAlerts(lastAlert)
$("account").onclick=()=>{$("personal").showModal();loadAlerts()}
$("closeAccount").onclick=()=>$("personal").close()
$("personal").onclose=()=>{$("changePassword").reset();$("changeError").textContent=""}
$("changePassword").onsubmit=async e=>{
 e.preventDefault()
 try{
  const password=$("newPassword").value
  if(password!==$("again").value)throw Error("Las contraseñas no coinciden.")
  await api("password",undefined,{password,current:$("currentPassword").value,otp:$("fresh").value})
  $("personal").close()
  token=""
  location.reload()
 }catch(err){$("changeError").textContent=err.message}
}
