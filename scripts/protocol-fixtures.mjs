// Independent Buffer encodings from the pinned runtime wire layout. No D codec
// is used to generate an expected byte, descriptor or account postimage.
import fs from 'node:fs';
import path from 'node:path';
import { root } from './toolchain.mjs';
export const le = (n, size = 8) => { const b = Buffer.alloc(size); for (let i=0;i<size;i++) b[i]=Number((BigInt(n)>>BigInt(8*i))&255n); return b; };
const cat = (...parts) => Buffer.concat(parts);
const key = n => Buffer.alloc(32,n);
const program = key(42);
const hex = b => b.length ? b.toString('hex') : '-';
const account = (n, length=0, flags=0) => ({ key:key(n),owner:key(n+64),lamports:BigInt(n)*1234567890123n,data:Buffer.alloc(length,n),flags });
function envelope(records, instruction, pointers=false) {
  let at=8; const chunks=[le(records.length)], views=[];
  for (const [i,r] of records.entries()) {
    if (typeof r==='number') {chunks.push(cat(Buffer.from([r]),Buffer.alloc(7)));views.push(views[r]);at+=8;continue;}
    const head=Buffer.alloc(88);head[0]=255;head[1]=r.flags&1;head[2]=(r.flags>>1)&1;head[3]=(r.flags>>2)&1;
    r.key.copy(head,8);r.owner.copy(head,40);le(r.lamports).copy(head,72);le(r.data.length).copy(head,80);
    const pad=Buffer.alloc((8-r.data.length%8)%8);
    views.push({...r,canonical:i,record:at,dataOffset:at+88});
    const wire=cat(head,r.data,Buffer.alloc(10240),pad,le(0xffffffffffffffffn));chunks.push(wire);at+=wire.length;
  }
  const ixLengthOffset=at;chunks.push(le(instruction.length),instruction,program);at+=40+instruction.length;
  const baseEnd=at;
  if(pointers)chunks.push(Buffer.alloc((8-at%8)%8),...views.map(v=>le(0x400000000n+BigInt(v.record))));
  const summary=cat(Buffer.from([records.length]),...views.map(v=>cat(Buffer.from([v.canonical,v.flags]),v.key,v.owner,le(v.data.length),le(v.lamports))));
  return {bytes:cat(...chunks),summary,views,ixLengthOffset,baseEnd};
}
function timer({budget=1000000n,first=0xffffffffffffffffn,period=7n,keys=Buffer.alloc(0),callback=Buffer.alloc(0)}={}) {
 return cat(Buffer.from([0]),key(17),le(first),le(period),le(budget),Buffer.from([keys.length/32,callback.length]),keys,callback);
}
function oracle({nonce=0xffffffffffffffffn,method=0,url=Buffer.from('https://example.invalid/inference'),post=Buffer.alloc(0),jsonPath=Buffer.from('$.answer'),max=16384,expiry=20n,fee=100000n}={}) {
 return cat(Buffer.from([0]),le(nonce),Buffer.from([method]),le(url.length,2),url,le(post.length,2),post,le(jsonPath.length,2),jsonPath,le(max,4),le(expiry),key(37),le(fee));
}
export function makeProtocolFixtures() {
 const native=[],raw=[];
 const add=(kind,name,bytes,status=0,expected=bytes)=>native.push([kind,name,hex(bytes),status,hex(status?Buffer.alloc(0):expected)]);
 const addRaw=(name,bytes,status,expected=Buffer.alloc(0),offset=0,mutation=Buffer.alloc(0))=>raw.push([name,hex(bytes),status,hex(expected),offset,hex(mutation)]);
 const goodFrames=[[],[account(1)], [account(1,1,3),0,account(2,7,4),1], Array.from({length:9},(_,i)=>account(i+1,[0,1,7,8,9,63,64,323,8192][i],i%8))];
 for(const [i,rs] of goodFrames.entries())for(const pointers of [false,true]) {
  const f=envelope(rs,Buffer.from([0]),pointers);add(pointers?'pointers':'frame',`frame-${i}-${pointers}`,f.bytes,0,f.summary);addRaw(`frame-${i}-${pointers}`,f.bytes,0,f.summary);
 }
 const f=envelope([account(1,7,3)],Buffer.from([0]));
 // Check truncation on both sides of all fields, data/reallocation and trailer.
 const boundaries=new Set([0,1,7,8,9,10,11,12,15,16,47,48,79,80,87,88,95,96,102,103,104,10342,10343,10344,10351,10352,...Array.from({length:42},(_,i)=>f.ixLengthOffset+i)]);
 for(const end of [...boundaries].sort((a,b)=>a-b))if(end<f.bytes.length)add('frame',`truncated-${end}`,f.bytes.subarray(0,end),200);
 const badFrame=(name,mutate,status,sbf=true)=>{const b=Buffer.from(f.bytes);mutate(b);add('frame',name,b,status);if(sbf)addRaw(name,b,status);};
 badFrame('too-many-accounts',b=>le(10).copy(b),201);
 badFrame('huge-account-count',b=>le(0xffffffffffffffffn).copy(b),201);
 for(const i of [9,10,11,12,13,14,15,10343])badFrame(`bad-flags-padding-${i}`,b=>b[i]=2,202);
 badFrame('forward-duplicate',b=>b[8]=0,202);
 badFrame('huge-account-length',b=>le(0xffffffffffffffffn).copy(b,88),201);
 badFrame('huge-instruction-length',b=>le(0xffffffffffffffffn).copy(b,f.ixLengthOffset),201);
 add('frame','trailing',cat(f.bytes,Buffer.from([0])),203);
 const duplicate=envelope([account(1),account(1)],Buffer.from([0]));add('frame','repeated-full-key',duplicate.bytes,202);addRaw('repeated-full-key',duplicate.bytes,202);
 const alias=envelope([account(1),0],Buffer.from([0]));alias.bytes[alias.ixLengthOffset-7]=1;add('frame','duplicate-padding',alias.bytes,202);addRaw('duplicate-padding',alias.bytes,202);
 const ptr=envelope([account(1)],Buffer.from([0]),true);
 for(const end of [ptr.baseEnd,ptr.bytes.length-1])add('pointers',`short-pointer-${end}`,ptr.bytes.subarray(0,end),200);
 for(const at of [ptr.baseEnd,ptr.bytes.length-8]){const b=Buffer.from(ptr.bytes);b[at]^=1;add('pointers',`bad-pointer-${at}`,b,202);}
 add('frame','unselected-extension',ptr.bytes,203);add('pointers','extra-pointer-tail',cat(ptr.bytes,le(0)),203);
 const maxData=envelope([account(1,1024*1024)],Buffer.alloc(8192));add('frame','maximum-data-instruction',maxData.bytes,0,maxData.summary);
 const tooLarge=Buffer.from(f.bytes);le(1024*1024+1).copy(tooLarge,88);add('frame','account-cap',tooLarge,201);
 const tooLong=Buffer.from(f.bytes);le(8193).copy(tooLong,f.ixLengthOffset);add('frame','instruction-cap',tooLong,201);
 const wires=[];
 const wire=(kind,name,b,status=0)=>{add(kind,name,b,status);wires.push({kind,name,b,status});};
 const t=timer(), tmax=timer({keys:cat(...Array.from({length:8},(_,i)=>key(i+1))),callback:Buffer.alloc(64,0x7f)});
 wire('timer','timer-min',t);wire('timer','timer-max',tmax);wire('timer','timer-one-shot',timer({first:0n,period:0n,budget:1n}));
 wire('timer','timer-zero-budget',timer({budget:0n}),301);wire('timer','timer-budget-cap',timer({budget:1000001n}),301);
 for(const [name,at,val]of [['keys',57,9],['callback',58,65],['opcode',0,1]]){const b=Buffer.from(t);b[at]=val;wire('timer',`timer-${name}`,b,at?301:300);}
 for(let i=0;i<t.length;i++)wire('timer',`timer-short-${i}`,t.subarray(0,i),300);
 wire('timer','timer-trailing',cat(t,Buffer.from([0])),300);
 wire('cancel','cancel-min',cat(Buffer.from([1]),le(1)));wire('cancel','cancel-max',cat(Buffer.from([1]),le(0xffffffffffffffffn)));wire('cancel','cancel-zero',cat(Buffer.from([1]),le(0)),301);
 wire('close','close',Buffer.from([4]));
 const o=oracle(),omax=oracle({method:1,url:Buffer.from('https://'+ 'x'.repeat(504)),post:Buffer.alloc(4096,0x5b),jsonPath:Buffer.alloc(64,0x61),expiry:3000n,fee:0xffffffffffffffffn});
 wire('oracle','oracle-get',o);wire('oracle','oracle-max',omax);wire('oracle','oracle-post-empty',oracle({method:1,nonce:0n,jsonPath:Buffer.alloc(0),max:1}));
 // These scheme-only URLs pass the pinned consensus codec, though a worker can refuse them.
 wire('oracle','oracle-http-prefix-only',oracle({url:Buffer.from('http://')}));
 for(const [name,opts] of Object.entries({method:{method:2},urlEmpty:{url:Buffer.alloc(0)},urlCap:{url:Buffer.from('https://'+ 'x'.repeat(505))},urlCase:{url:Buffer.from('HTTPS://x')},urlSpace:{url:Buffer.from('https://a b')},urlControl:{url:Buffer.from('https://a\x7f')},getBody:{post:Buffer.from('x')},postCap:{method:1,post:Buffer.alloc(4097)},pathCap:{jsonPath:Buffer.alloc(65)},maxZero:{max:0},maxCap:{max:16385},expiryLow:{expiry:19n},expiryHigh:{expiry:3001n},feeLow:{fee:99999n}})) wire('oracle',`oracle-${name}`,oracle(opts),301);
 for(let i=0;i<o.length;i++)wire('oracle',`oracle-short-${i}`,o.subarray(0,i),300);
 for(const i of [522,523,524,4619,4620,4621,4685,4686,omax.length-1])wire('oracle',`oracle-max-short-${i}`,omax.subarray(0,i),300);
 wire('oracle','oracle-trailing',cat(o,Buffer.from([0])),300);
 const wrongOp=Buffer.from(o);wrongOp[0]=1;wire('oracle','oracle-opcode',wrongOp,300);
 const scratch=()=>({...account(9,4800,2),owner:program,data:Buffer.alloc(4800,0xa5)});
 for(const {kind,name,b,status}of wires) {
  // Empty bodies are rejected by the outer probe before codec dispatch.
  const offsets=status?[0]:Array.from({length:Math.ceil(b.length/1024)},(_,i)=>i*1024);
  for(const offset of offsets) {
   const instruction=cat(Buffer.from([{timer:1,cancel:2,oracle:3,close:4}[kind]]),le(offset,2),b);
   const e=envelope([scratch()],instruction,true);
   addRaw(`${name}-${offset}`,e.bytes,status||0,status?Buffer.alloc(0):b.subarray(offset,offset+1024),status?0:e.views[0].dataOffset,status?Buffer.alloc(0):b);
  }
 }
 for(const [name,alter,status]of [
  ['wrong-owner',s=>s.owner=key(99),204],['readonly',s=>s.flags=0,204],['executable',s=>s.flags=6,204],['short-output',s=>s.data=Buffer.alloc(t.length-1,0xa5),302]
 ]){const s=scratch();alter(s);const e=envelope([s],cat(Buffer.from([1,0,0]),t));addRaw(name,e.bytes,status);}
 for(const offset of [t.length,65535]){const e=envelope([scratch()],cat(Buffer.from([1]),le(offset,2),t));addRaw(`chunk-out-of-range-${offset}`,e.bytes,301);}
 const out=path.join(root,'build/fixtures');fs.mkdirSync(out,{recursive:true});
 fs.writeFileSync(path.join(out,'protocol-native.tsv'),native.map(v=>v.join('\t')).join('\n')+'\n');
 fs.writeFileSync(path.join(out,'protocol-sbf.tsv'),raw.map(v=>v.join('\t')).join('\n')+'\n');
 return {nativeCases:native.length,sbfCases:raw.length};
}
