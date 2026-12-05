// Mini City Online: HTTP + WebSocket server with zero dependencies.
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto'),zlib=require('zlib');
const PORT=process.env.PORT||3000,DATA=process.env.DATA_DIR||path.join(__dirname,'data'),PUB=path.join(__dirname,'public');
fs.mkdirSync(DATA,{recursive:true});

// ---------- accounts ----------
const UF=path.join(DATA,'users.json');let users={};
try{users=JSON.parse(fs.readFileSync(UF,'utf8'))}catch(e){}
let dirty=false;const markDirty=()=>{dirty=true};
setInterval(()=>{if(!dirty)return;dirty=false;try{fs.writeFileSync(UF+'.tmp',JSON.stringify(users));fs.renameSync(UF+'.tmp',UF)}catch(e){console.error('save failed',e.message)}},4000);
const hashPw=(p,salt)=>crypto.scryptSync(p,salt,32).toString('hex');
const NICK=/^[\p{L}\p{N}_]{3,16}$/u;
function createUser(nick,pass){const salt=crypto.randomBytes(16).toString('hex');users[nick.toLowerCase()]={nick,salt,hash:hashPw(pass,salt),profile:{money:0,level:0,owned:{}}};markDirty()}
// ACCOUNTS="nick1:pass1,nick2:pass2" creates accounts at every start (useful on free Render disks)
(process.env.ACCOUNTS||'').split(',').map(s=>s.trim()).filter(Boolean).forEach(s=>{const i=s.indexOf(':');if(i<1)return;const n=s.slice(0,i),p=s.slice(i+1);if(NICK.test(n)&&p.length>=4&&!users[n.toLowerCase()])createUser(n,p)});
// signed stateless tokens survive restarts when SECRET is set
let SECRET=process.env.SECRET;
if(!SECRET){const sf=path.join(DATA,'secret.txt');try{SECRET=fs.readFileSync(sf,'utf8')}catch(e){SECRET=crypto.randomBytes(32).toString('hex');try{fs.writeFileSync(sf,SECRET)}catch(e2){}}}
const sign=s=>crypto.createHmac('sha256',SECRET).update(s).digest('hex').slice(0,32);
const makeToken=key=>{const b=key+'.'+(Date.now()+30*864e5);return Buffer.from(b).toString('base64url')+'.'+sign(b)};
function verifyToken(t){try{const[bb,sg]=String(t).split('.');const b=Buffer.from(bb,'base64url').toString();if(sign(b)!==sg)return null;const i=b.lastIndexOf('.');if(+b.slice(i+1)<Date.now())return null;const u=users[b.slice(0,i)];return u?b.slice(0,i):null}catch(e){return null}}
const fails=new Map();
function limited(ip){const f=fails.get(ip);return f&&f.n>=12&&Date.now()-f.t<10*60*1000}
function fail(ip){const f=fails.get(ip);if(!f||Date.now()-f.t>10*60*1000)fails.set(ip,{n:1,t:Date.now()});else f.n++}

// ---------- http ----------
const MIME={'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.json':'application/json','.glb':'model/gltf-binary','.png':'image/png','.jpg':'image/jpeg','.svg':'image/svg+xml','.ico':'image/x-icon'};
const gzCache=new Map();
function json(res,code,obj){const b=JSON.stringify(obj);res.writeHead(code,{'Content-Type':'application/json','Content-Length':Buffer.byteLength(b)});res.end(b)}
function serveStatic(req,res){
  let p=decodeURIComponent(new URL(req.url,'http://x').pathname);if(p.endsWith('/'))p+='index.html';
  const f=path.join(PUB,path.normalize(p));if(!f.startsWith(PUB)){res.writeHead(403);return res.end()}
  fs.stat(f,(e,st)=>{if(e||!st.isFile()){res.writeHead(404);return res.end('Not found')}
    const ext=path.extname(f).toLowerCase(),h={'Content-Type':MIME[ext]||'application/octet-stream','Cache-Control':ext==='.glb'?'public, max-age=86400':'no-cache'};
    const gz=/\bgzip\b/.test(req.headers['accept-encoding']||'')&&(ext==='.glb'||ext==='.html'||ext==='.js');
    if(!gz){h['Content-Length']=st.size;res.writeHead(200,h);return fs.createReadStream(f).pipe(res)}
    const k=f+st.mtimeMs;let c=gzCache.get(k);
    const send=b=>{h['Content-Encoding']='gzip';h['Content-Length']=b.length;res.writeHead(200,h);res.end(b)};
    if(c)return send(c);
    fs.readFile(f,(e2,buf)=>{if(e2){res.writeHead(500);return res.end()}zlib.gzip(buf,{level:6},(e3,z)=>{if(e3){res.writeHead(500);return res.end()}gzCache.set(k,z);send(z)})})})}
const server=http.createServer((req,res)=>{
  const url=new URL(req.url,'http://x');
  if(url.pathname==='/health'){res.writeHead(200);return res.end('ok')}
  if(url.pathname==='/api/auth'&&req.method==='POST'){
    const ip=req.headers['x-forwarded-for']?String(req.headers['x-forwarded-for']).split(',')[0].trim():req.socket.remoteAddress;
    if(limited(ip))return json(res,429,{error:'Too many attempts, wait 10 minutes'});
    let body='';req.on('data',d=>{body+=d;if(body.length>2048)req.destroy()});
    req.on('end',()=>{let o;try{o=JSON.parse(body)}catch(e){return json(res,400,{error:'Bad request'})}
      const nick=String(o.nick||'').trim(),pass=String(o.pass||''),key=nick.toLowerCase();
      if(!NICK.test(nick))return json(res,400,{error:'Nickname: 3-16 letters, digits or _'});
      if(pass.length<4||pass.length>64)return json(res,400,{error:'Password: 4-64 characters'});
      if(o.mode==='register'){if(users[key])return json(res,409,{error:'Nickname is taken'});createUser(nick,pass);return json(res,200,{ok:1,token:makeToken(key),nick})}
      const u=users[key];
      if(!u||!crypto.timingSafeEqual(Buffer.from(hashPw(pass,u.salt),'hex'),Buffer.from(u.hash,'hex'))){fail(ip);return json(res,401,{error:'Wrong nickname or password'})}
      json(res,200,{ok:1,token:makeToken(key),nick:u.nick})});return}
  serveStatic(req,res)});

// ---------- websocket (RFC 6455, minimal) ----------
const GUID='258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
function wsFrame(op,payload){const n=payload.length;let h;
  if(n<126)h=Buffer.from([0x80|op,n]);else if(n<65536){h=Buffer.alloc(4);h[0]=0x80|op;h[1]=126;h.writeUInt16BE(n,2)}else{h=Buffer.alloc(10);h[0]=0x80|op;h[1]=127;h.writeBigUInt64BE(BigInt(n),2)}
  return Buffer.concat([h,payload])}
function makeConn(socket,onMsg,onClose){
  let buf=Buffer.alloc(0),frag=[],closed=false;const c={alive:true,
    send(o){if(!closed&&socket.writable)socket.write(wsFrame(1,Buffer.from(typeof o==='string'?o:JSON.stringify(o))))},
    close(code,reason){if(closed)return;closed=true;try{const r=Buffer.from(reason||'');const p=Buffer.alloc(2+r.length);p.writeUInt16BE(code||1000,0);r.copy(p,2);socket.write(wsFrame(8,p))}catch(e){}socket.end();onClose&&onClose()},
    ping(){if(!closed&&socket.writable)socket.write(wsFrame(9,Buffer.alloc(0)))}};
  socket.on('data',d=>{buf=Buffer.concat([buf,d]);
    for(;;){if(buf.length<2)return;const b0=buf[0],b1=buf[1],op=b0&15,fin=!!(b0&128),masked=!!(b1&128);let len=b1&127,o=2;
      if(len===126){if(buf.length<4)return;len=buf.readUInt16BE(2);o=4}else if(len===127){if(buf.length<10)return;len=Number(buf.readBigUInt64BE(2));o=10}
      if(len>262144){c.close(1009,'too big');return}
      if(buf.length<o+(masked?4:0)+len)return;
      let payload;if(masked){const m=buf.slice(o,o+4);o+=4;payload=Buffer.from(buf.slice(o,o+len));for(let i=0;i<len;i++)payload[i]^=m[i&3]}else payload=buf.slice(o,o+len);
      buf=buf.slice(o+len);
      if(op===8){c.close(1000);return}
      if(op===9){if(!closed)socket.write(wsFrame(10,payload));continue}
      if(op===10)continue;
      if(op===1||op===0){frag.push(payload);if(fin){const t=Buffer.concat(frag).toString();frag=[];try{onMsg(t)}catch(e){}}}}});
  socket.on('close',()=>{if(!closed){closed=true;onClose&&onClose()}});socket.on('error',()=>{});
  return c}

// ---------- game state ----------
let nextId=1;const players=new Map(),carsSt=new Map(),carOwner=new Map(),carWriter=new Map(),changedCars=new Set(),changedOwners=new Set();
const num=v=>typeof v==='number'&&isFinite(v);
const bcast=(o,except)=>{const s=JSON.stringify(o);for(const p of players.values())if(p!==except)p.c.send(s)};
function onConnect(c,key,sock){
  const u=users[key];
  for(const p of players.values())if(p.key===key){p.c.send({t:'kick'});p.c.close(4002,'other login')}
  const p={id:nextId++,key,nick:u.nick,c,s:null};players.set(p.id,p);
  p.c=c;
  c.send({t:'init',id:p.id,nick:u.nick,profile:u.profile,players:[...players.values()].filter(q=>q!==p).map(q=>({id:q.id,nick:q.nick})),cars:[...carsSt.values()],owners:[...carOwner.entries()]});
  bcast({t:'join',id:p.id,nick:u.nick},p);return p}
function dropPlayer(p){if(!players.delete(p.id))return;for(const[i,o]of carOwner)if(o===p.id){carOwner.delete(i);changedOwners.add(i)}bcast({t:'leave',id:p.id});}
function onMsg(p,txt){const m=JSON.parse(txt);
  if(m.t==='s'){if([m.x,m.z,m.r,m.y,m.mv].every(num)&&typeof m.m==='string'&&typeof m.rm==='string')p.s=[p.id,+m.x.toFixed(2),+m.z.toFixed(2),+m.r.toFixed(2),+m.y.toFixed(2),m.m.slice(0,8),m.rm.slice(0,24),+m.mv.toFixed(2),m.sit?1:0,m.car|0]}
  else if(m.t==='cars'&&Array.isArray(m.list)){for(const a of m.list.slice(0,32)){if(!Array.isArray(a)||a.length<6||!a.every(num))continue;const i=a[0]|0;if(i<0||i>31)continue;const ow=carOwner.get(i);if(ow!=null&&ow!==p.id)continue;carsSt.set(i,[i,a[1],a[2],a[3],a[4],a[5]]);carWriter.set(i,p.id);changedCars.add(i)}}
  else if(m.t==='claim'){const i=m.car|0;if(i<0||i>31)return;const ow=carOwner.get(i);if(ow==null||ow===p.id){carOwner.set(i,p.id);changedOwners.add(i)}}
  else if(m.t==='release'){const i=m.car|0;if(carOwner.get(i)===p.id){carOwner.delete(i);changedOwners.add(i)}}
  else if(m.t==='save'){const u=users[p.key];if(!u||!num(m.money)||!num(m.level))return;const ow={};if(m.owned&&typeof m.owned==='object')for(const k of Object.keys(m.owned).slice(0,200))if(/^\d{1,3}:\d{1,2}:[AB]$/.test(k))ow[k]=1;u.profile={money:Math.max(0,Math.min(1e9,Math.floor(m.money))),level:Math.max(0,Math.min(5,m.level|0)),owned:ow};markDirty()}}
server.on('upgrade',(req,socket)=>{
  const url=new URL(req.url,'http://x');const key=req.headers['sec-websocket-key'];
  if(url.pathname!=='/ws'||!key){socket.destroy();return}
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+crypto.createHash('sha1').update(key+GUID).digest('base64')+'\r\n\r\n');
  socket.setNoDelay(true);
  const ukey=verifyToken(url.searchParams.get('token'));let p=null;
  const c=makeConn(socket,t=>{if(p)onMsg(p,t)},()=>{if(p)dropPlayer(p)});
  if(!ukey){c.close(4001,'auth');return}
  p=onConnect(c,ukey)});
setInterval(()=>{ // 15 Hz broadcast
  if(!players.size){changedCars.clear();changedOwners.clear();return}
  const list=[];for(const p of players.values())if(p.s)list.push(p.s);
  if(list.length)bcast({t:'p',list});
  if(changedCars.size){const by=new Map();for(const i of changedCars){const w=carWriter.get(i);(by.get(w)||by.set(w,[]).get(w)).push(carsSt.get(i))}
    for(const p of players.values()){const out=[];for(const[w,l]of by)if(w!==p.id)out.push(...l);if(out.length)p.c.send({t:'c',list:out})}changedCars.clear()}
  if(changedOwners.size){bcast({t:'o',list:[...changedOwners].map(i=>[i,carOwner.has(i)?carOwner.get(i):-1])});changedOwners.clear()}},66);
setInterval(()=>{for(const p of players.values())p.c.ping()},25000);
server.listen(PORT,()=>console.log('Mini City Online on :'+PORT));
