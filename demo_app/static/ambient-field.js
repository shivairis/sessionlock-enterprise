/* Illustrative signal paths, not detections. No requests or credential access. */
(() => {
    const host = document.querySelector('.overview-command');
    if (!host) return;
    const canvas = document.createElement('canvas');
    canvas.className = 'ambient-field';
    canvas.setAttribute('aria-hidden', 'true');
    host.prepend(canvas);
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    const motion = matchMedia('(prefers-reduced-motion: reduce)');
    let width = 0, height = 0, ratio = 1, frame, visible = true, previous = 0;
    const pointer = {x:0, y:0, tx:0, ty:0};
    const visual = host.querySelector('.overview-hero-visual');
    let geometry;

    function measure() {
        const box = host.getBoundingClientRect();
        width = box.width; height = box.height;
        const stage = visual?.getBoundingClientRect();
        geometry = stage && {left:stage.left-box.left, top:stage.top-box.top, width:stage.width, height:stage.height};
        ratio = Math.min(devicePixelRatio || 1, 2);
        canvas.width = Math.round(width * ratio); canvas.height = Math.round(height * ratio);
        draw(performance.now());
    }
    function square(x,y,size,color) {ctx.fillStyle=color; ctx.fillRect(x-size/2,y-size/2,size,size);}
    function orbit(a,r,phase) {
        return {x:Math.cos(a)*r, y:Math.sin(a)*r*.36+Math.cos(a+phase)*r*.20};
    }
    function draw(now) {
        ctx.setTransform(ratio,0,0,ratio,0,0);ctx.clearRect(0,0,width,height);
        const seconds = motion.matches ? 1.5 : now/1000;
        pointer.x+=(pointer.tx-pointer.x)*.045;pointer.y+=(pointer.ty-pointer.y)*.045;
        const box=geometry;
        if(!box||!box.width||!box.height)return;
        const {left,top}=box;
        // Reserve space for the caption, status and the complete moving rings.
        const padding=26;
        const centerX=Math.min(width-padding,Math.max(padding,left+box.width*.44));
        const upper=Math.max(padding,top+76), lower=Math.min(height-padding,top+box.height-66);
        const centerY=(upper+lower)/2;
        const radius=Math.max(0,Math.min(box.width*.62,280,
            centerX-padding,width-centerX-padding,(lower-upper)/1.12));
        if(radius<16)return;
        const phase=seconds*.22;
        const shiftX=motion.matches?0:pointer.x, shiftY=motion.matches?0:pointer.y;
        ctx.save();ctx.beginPath();ctx.rect(1,1,width-2,height-2);ctx.clip();
        ctx.translate(centerX+shiftX,centerY+shiftY);
        const field = ctx.createLinearGradient(-width*.8,0,radius*1.5,0);
        field.addColorStop(0,'rgba(133,185,235,.025)');
        field.addColorStop(.48,'rgba(133,185,235,.07)');
        field.addColorStop(1,'rgba(133,185,235,.20)');
        for(let i=0;i<18;i++){
            ctx.beginPath();ctx.lineWidth=i%4===0?.8:.5;
            ctx.strokeStyle=field;
            const spread=i/17;
            const offsetX=(width*.5-centerX)*spread;
            const offsetY=(height*.5-centerY)*spread;
            const halfWidth=radius*.9+(width*.5-padding-radius*.9)*spread;
            const reachY=Math.min(centerY+offsetY-padding,height-padding-centerY-offsetY);
            const halfHeight=Math.min(radius*.46+spread*height*.15,reachY);
            const contourPhase=.6+Math.sin(seconds*.16+i*.12)*.18;
            const contourPoint=a=>{
                const p=orbit(a,1,contourPhase);
                return {x:p.x*halfWidth+offsetX,y:p.y*halfHeight/.56+offsetY};
            };
            for(let j=0;j<=100;j++){
                const a=j/100*Math.PI*2;
                const p=contourPoint(a);
                if(j===0)ctx.moveTo(p.x,p.y);else ctx.lineTo(p.x,p.y);
            }
            ctx.stroke();
            if(i%3===0){
                const angle=seconds*(.10+i*.004)+i;
                const p=contourPoint(angle);
                const tail=contourPoint(angle-.065);
                ctx.beginPath();ctx.moveTo(tail.x,tail.y);ctx.lineTo(p.x,p.y);
                ctx.strokeStyle='rgba(170,216,245,.24)';ctx.lineWidth=1.2;ctx.stroke();
            }
        }
        for(let lane=0;lane<5;lane++){
            const r=radius*(.70+lane*.065), tilt=phase+lane*.62;
            ctx.beginPath();
            for(let j=0;j<=120;j++){
                const a=j/120*Math.PI*2, p=orbit(a,r,tilt);
                if(j===0)ctx.moveTo(p.x,p.y);else ctx.lineTo(p.x,p.y);
            }
            const ribbon=ctx.createLinearGradient(-r,-r*.4,r,r*.4);
            ribbon.addColorStop(0,'rgba(105,163,224,.05)');
            ribbon.addColorStop(.28,'rgba(112,177,233,.34)');
            ribbon.addColorStop(.53,lane===2?'rgba(218,241,255,.8)':'rgba(163,205,239,.46)');
            ribbon.addColorStop(.78,'rgba(126,197,212,.32)');
            ribbon.addColorStop(1,'rgba(105,163,224,.06)');
            ctx.strokeStyle=ribbon;ctx.lineWidth=lane===2?1.5:.8;ctx.stroke();
            for(let packet=0;packet<4;packet++){
                const a=seconds*(.38+lane*.045)+packet*Math.PI/2+lane;
                const p=orbit(a,r,tilt);
                const tail=orbit(a-.10,r,tilt);
                ctx.beginPath();ctx.moveTo(tail.x,tail.y);ctx.lineTo(p.x,p.y);
                const depth=(Math.sin(a)+1)/2;
                ctx.strokeStyle=`rgba(183,225,245,${.3+depth*.55})`;ctx.lineWidth=1+depth;ctx.stroke();
                square(p.x,p.y,1.6+depth*1.2,`rgba(222,244,255,${.45+depth*.5})`);
            }
        }
        // Give the sculptural seal a large, responsive focal presence.
        ctx.save();
        const sealScale=Math.min(2.05,Math.max(1.15,box.width/235),radius/65,(lower-upper)/125);
        ctx.translate(0,motion.matches?0:Math.sin(seconds*.75)*6);
        ctx.rotate(motion.matches?0:Math.sin(seconds*.28)*.018);
        ctx.scale(sealScale,sealScale);
        // Stacked, oblique plates form the central SessionLock seal.
        for(let level=3;level>=0;level--){
            const y=level*(9+(motion.matches?0:Math.sin(seconds*.9)*1.2))-18;
            ctx.beginPath();ctx.moveTo(0,y-39);ctx.lineTo(47,y-12);ctx.lineTo(0,y+15);ctx.lineTo(-47,y-12);ctx.closePath();
            const plate=ctx.createLinearGradient(-47,y-39,47,y+15);
            if(level===0){
                plate.addColorStop(0,'#fbfdff');plate.addColorStop(.45,'#e2effb');plate.addColorStop(1,'#91b3d5');
                ctx.shadowColor='rgba(132,193,237,.24)';ctx.shadowBlur=25;
            }else{
                plate.addColorStop(0,`rgba(90,140,184,${.7-level*.12})`);
                plate.addColorStop(1,`rgba(18,43,74,${.95-level*.10})`);
            }
            ctx.fillStyle=plate;ctx.fill();ctx.shadowBlur=0;
            ctx.strokeStyle=level===0?'rgba(244,251,255,.9)':'rgba(115,165,205,.5)';ctx.lineWidth=.8;ctx.stroke();
        }
        ctx.fillStyle='#18385c';ctx.font='italic 30px Georgia';ctx.textAlign='center';ctx.fillText('S',0,-23);
        ctx.restore();
        ctx.restore();
    }
    function tick(now){
        frame=undefined;
        if(!visible||document.hidden||motion.matches)return;
        if(now-previous>32){draw(now);previous=now;}
        frame=requestAnimationFrame(tick);
    }
    function start(){cancelAnimationFrame(frame);draw(performance.now());if(visible&&!document.hidden&&!motion.matches)frame=requestAnimationFrame(tick);}
    host.addEventListener('pointermove',event=>{
        if(motion.matches||event.pointerType!=='mouse')return;
        const box=host.getBoundingClientRect();
        pointer.tx=((event.clientX-box.left)/box.width-.5)*10;
        pointer.ty=((event.clientY-box.top)/box.height-.5)*8;
    },{passive:true});
    host.addEventListener('pointerleave',()=>{pointer.tx=pointer.ty=0;});
    const resize=new ResizeObserver(measure);
    resize.observe(host);
    if(visual)resize.observe(visual);
    if('IntersectionObserver' in window)new IntersectionObserver(entries=>{visible=entries[0].isIntersecting;start();}).observe(host);
    motion.addEventListener('change',start);document.addEventListener('visibilitychange',start);
    window.addEventListener('pagehide',()=>cancelAnimationFrame(frame));window.addEventListener('pageshow',start);
    measure();start();
})();
