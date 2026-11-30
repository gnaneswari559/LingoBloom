import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import morgan from 'morgan';
import nodemailer from 'nodemailer';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import {z} from 'zod';
import {prisma} from './db.js';
import {signAccess,signRefresh,hashToken,requireAuth} from './security.js';
import {signupSchema,loginSchema,submitSchema} from './validators.js';

const app=express();
const port=Number(process.env.PORT||4000);
const defaultOrigins=['http://localhost:5173','http://127.0.0.1:5173','http://0.0.0.0:5173'];
export function isAllowedOrigin(origin, configuredOrigins=[]){
  if(!origin)return true;
  const origins=[...configuredOrigins.flatMap(v=>String(v).split(',').map(s=>s.trim()).filter(Boolean)),...defaultOrigins];
  if(origins.includes(origin))return true;
  try{
    const {protocol,hostname,port}=new URL(origin);
    if(protocol!=='http:'&&protocol!=='https:')return false;
    const host=hostname.toLowerCase();
    if(['localhost','127.0.0.1','0.0.0.0','::1'].includes(host))return true;
    if(/^\d+\.\d+\.\d+\.\d+$/.test(host)){
      const [a,b,c,d]=host.split('.').map(Number);
      if(a===127||a===0)return true;
      if(a===10)return true;
      if(a===192&&b===168)return true;
      if(a===172&&(b>=16&&b<=31))return true;
      if(a===169&&b===254)return true;
    }
    return false;
  }catch{return false;}
}
if(process.env.NODE_ENV==='production'){for(const k of ['DATABASE_URL','FRONTEND_URL','JWT_ACCESS_SECRET','JWT_REFRESH_SECRET','SMTP_HOST','SMTP_PORT','SMTP_USER','SMTP_PASS','EMAIL_FROM','APP_URL'])if(!process.env[k]||process.env[k].includes('replace_with'))throw new Error(`Missing secure production setting: ${k}`);if(process.env.JWT_ACCESS_SECRET.length<32||process.env.JWT_REFRESH_SECRET.length<32)throw new Error('JWT secrets must be at least 32 characters in production');if(process.env.FRONTEND_URL.includes('your-domain.example')||process.env.APP_URL.includes('your-domain.example')||process.env.SMTP_HOST.includes('your-provider.example')||process.env.EMAIL_FROM.includes('example.com'))throw new Error('Replace production example domains with real deployment values');if(!process.env.FRONTEND_URL.startsWith('https://')||!process.env.APP_URL.startsWith('https://'))throw new Error('Production FRONTEND_URL and APP_URL must use HTTPS');if(process.env.GOOGLE_CLIENT_ID&&(!process.env.GOOGLE_REDIRECT_URI||!process.env.GOOGLE_REDIRECT_URI.startsWith('https://')))throw new Error('Production Google redirect URI must use HTTPS');}
app.disable('x-powered-by');
if(process.env.NODE_ENV==='production')app.set('trust proxy',1);
app.use(helmet());
const corsOrigins=(process.env.FRONTEND_URL||'http://localhost:5173').split(',').map(s=>s.trim()).filter(Boolean);
app.use(cors({origin:(origin,callback)=>{if(!origin||isAllowedOrigin(origin,corsOrigins)){callback(null,true);return;}callback(new Error('Not allowed by CORS'));},credentials:true}));
app.use(express.json({limit:'64kb'}));
app.use(morgan(process.env.NODE_ENV==='production'?'combined':'dev'));
app.use('/api/auth/login',rateLimit({windowMs:60_000,limit:10,standardHeaders:true,legacyHeaders:false}));
app.use('/api/auth/signup',rateLimit({windowMs:60_000,limit:10,standardHeaders:true,legacyHeaders:false}));
app.use('/api/auth/password-reset/request',rateLimit({windowMs:60_000,limit:5,standardHeaders:true,legacyHeaders:false}));
app.use('/api',rateLimit({windowMs:60_000,limit:100,standardHeaders:true,legacyHeaders:false}));
const safeUser=u=>({id:u.id,email:u.email,username:u.username,nativeLang:u.nativeLang,targetLang:u.targetLang,dailyGoal:u.dailyGoal,timezone:u.timezone,streakCount:u.streakCount,bestStreak:u.bestStreak,gems:u.gems,hearts:u.hearts,xp:u.xp,weeklyXp:u.weeklyXp,leagueTier:u.leagueTier,isAdmin:u.isAdmin,isInstructor:u.isInstructor});
const norm=s=>String(s??'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').trim().toLocaleLowerCase();
function dateInZone(date,timezone='Asia/Kolkata'){const p=new Intl.DateTimeFormat('en-US',{timeZone:timezone,year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(date);const v=Object.fromEntries(p.map(x=>[x.type,x.value]));return `${v.year}-${v.month}-${v.day}`;}
function shiftDate(dateString,days){const d=new Date(`${dateString}T12:00:00Z`);d.setUTCDate(d.getUTCDate()+days);return d.toISOString().slice(0,10);}
function tokenPair(user){const accessToken=signAccess(user),r=signRefresh(user);return {accessToken,refreshToken:r.token,refreshHash:r.hash}}
async function saveRefresh(userId,hash){await prisma.refreshToken.create({data:{userId,tokenHash:hash,expiresAt:new Date(Date.now()+Number(process.env.REFRESH_TOKEN_DAYS||7)*86400000)}})}
function makeOAuthState(){const payload=Buffer.from(JSON.stringify({iat:Date.now(),nonce:crypto.randomBytes(18).toString('hex')})).toString('base64url');const sig=crypto.createHmac('sha256',process.env.JWT_ACCESS_SECRET).update(payload).digest('base64url');return `${payload}.${sig}`}
function validOAuthState(state){try{const [payload,sig]=String(state||'').split('.');if(!payload||!sig)return false;const expected=crypto.createHmac('sha256',process.env.JWT_ACCESS_SECRET).update(payload).digest();const actual=Buffer.from(sig,'base64url');if(actual.length!==expected.length||!crypto.timingSafeEqual(actual,expected))return false;const data=JSON.parse(Buffer.from(payload,'base64url').toString());return Number.isFinite(data.iat)&&Date.now()-data.iat<10*60*1000&&Date.now()>=data.iat}catch{return false}}
async function sendPasswordResetEmail(email,resetUrl){if(!process.env.SMTP_HOST){if(process.env.NODE_ENV==='production')throw new Error('SMTP is not configured');console.info(`[DEV PASSWORD RESET] ${email}: ${resetUrl}`);return}const transporter=nodemailer.createTransport({host:process.env.SMTP_HOST,port:Number(process.env.SMTP_PORT||587),secure:process.env.SMTP_SECURE==='true',auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}});await transporter.sendMail({from:process.env.EMAIL_FROM,to:email,subject:'Reset your LingoBloom password',text:`Use this one-time link to reset your password. It expires in 30 minutes.

${resetUrl}

If you did not request this, you can ignore this email.`})}
async function logEvent(userId,eventType,payload={}){try{await prisma.userEvent.create({data:{userId,eventType,payload}})}catch{}}
async function ensureQuests(userId,timezone='Asia/Kolkata'){
 const date=dateInZone(new Date(),timezone);
 const specs=[['LESSON',1],['XP',30],['CORRECT_STREAK',5]];
 for(const [questType,target] of specs)await prisma.questProgress.upsert({where:{userId_questDate_questType:{userId,questDate:date,questType}},create:{userId,questDate:date,questType,target},update:{}});
 return prisma.questProgress.findMany({where:{userId,questDate:date}});
}
async function lessonUnlocked(userId,skill){if(skill.rowPosition<=0)return true;const previous=await prisma.skill.findMany({where:{courseId:skill.courseId,rowPosition:skill.rowPosition-1},select:{id:true}});if(!previous.length)return true;const progress=await prisma.userSkillProgress.findMany({where:{userId,skillId:{in:previous.map(x=>x.id)}},select:{skillId:true,crownLevel:true}});return previous.every(x=>(progress.find(y=>y.skillId===x.id)?.crownLevel||0)>=1)}
function updateStreak(user){
 const today=dateInZone(new Date(),user.timezone||'Asia/Kolkata');
 if(user.lastLessonDate===today)return {streakCount:user.streakCount,lastLessonDate:today};
 const yesterday=shiftDate(today,-1);
 const streakCount=user.lastLessonDate===yesterday?user.streakCount+1:1;
 return {streakCount,bestStreak:Math.max(user.bestStreak,streakCount),lastLessonDate:today};
}
app.get('/api/health',async(req,res)=>{let db='ok';try{await prisma.$queryRaw`SELECT 1`}catch{db='error'}res.status(db==='ok'?200:503).json({status:db==='ok'?'ok':'degraded',database:db,time:new Date().toISOString()})});

app.post('/api/auth/signup',async(req,res,next)=>{
 try{const parsed=signupSchema.safeParse(req.body);if(!parsed.success)return res.status(400).json({error:'Invalid input',details:parsed.error.flatten()});
 const v=parsed.data,email=v.email.toLowerCase();
 if(await prisma.user.findFirst({where:{OR:[{email},{username:v.username}]}}))return res.status(409).json({error:'Email or username is already registered'});
 const user=await prisma.user.create({data:{email,username:v.username,passwordHash:await bcrypt.hash(v.password,12),nativeLang:v.nativeLang||'English',targetLang:v.targetLang||'Spanish',dailyGoal:v.dailyGoal||10,timezone:v.timezone||'Asia/Kolkata'}});
 const tokens=tokenPair(user);await saveRefresh(user.id,tokens.refreshHash);await logEvent(user.id,'signup');
 res.status(201).json({user:safeUser(user),accessToken:tokens.accessToken,refreshToken:tokens.refreshToken});
 }catch(e){next(e)}
});
app.post('/api/auth/login',async(req,res,next)=>{
 try{const parsed=loginSchema.safeParse(req.body);if(!parsed.success)return res.status(400).json({error:'Enter a valid email and password'});
 const v=parsed.data;const user=await prisma.user.findUnique({where:{email:v.email.toLowerCase()}});
 if(!user||!await bcrypt.compare(v.password,user.passwordHash))return res.status(401).json({error:'Email or password is incorrect'});
 const t=tokenPair(user);await saveRefresh(user.id,t.refreshHash);await logEvent(user.id,'login');res.json({user:safeUser(user),accessToken:t.accessToken,refreshToken:t.refreshToken});
 }catch(e){next(e)}
});
app.post('/api/auth/refresh',async(req,res,next)=>{
 try{const token=z.string().min(30).safeParse(req.body?.refreshToken);if(!token.success)return res.status(400).json({error:'Refresh token required'});
 const old=await prisma.refreshToken.findUnique({where:{tokenHash:hashToken(token.data)}});
 if(!old||old.revokedAt||old.expiresAt<new Date())return res.status(401).json({error:'Refresh token expired; please sign in again'});
 const user=await prisma.user.findUnique({where:{id:old.userId}});if(!user)return res.status(401).json({error:'Account not found'});
 const t=tokenPair(user);
 await prisma.$transaction(async tx=>{const rotated=await tx.refreshToken.updateMany({where:{id:old.id,revokedAt:null,expiresAt:{gt:new Date()}},data:{revokedAt:new Date()}});if(rotated.count!==1)throw new Error('Refresh token has already been used');await tx.refreshToken.create({data:{userId:user.id,tokenHash:t.refreshHash,expiresAt:new Date(Date.now()+Number(process.env.REFRESH_TOKEN_DAYS||7)*86400000)}})});
 res.json({user:safeUser(user),accessToken:t.accessToken,refreshToken:t.refreshToken});
 }catch(e){if(e.message==='Refresh token has already been used')return res.status(401).json({error:'Refresh token is invalid or has already been used'});next(e)}
});
app.post('/api/auth/logout',async(req,res,next)=>{
 try{const t=z.string().min(30).safeParse(req.body?.refreshToken);if(t.success)await prisma.refreshToken.updateMany({where:{tokenHash:hashToken(t.data),revokedAt:null},data:{revokedAt:new Date()}});res.json({ok:true})}catch(e){next(e)}
});
app.post('/api/auth/password-reset/request',async(req,res,next)=>{try{const p=z.object({email:z.string().email().max(254)}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Enter a valid email address'});const user=await prisma.user.findUnique({where:{email:p.data.email.toLowerCase()}});if(user){await prisma.passwordResetToken.deleteMany({where:{userId:user.id,OR:[{expiresAt:{lte:new Date()}},{usedAt:{not:null}}]}});const raw=crypto.randomBytes(32).toString('base64url');await prisma.passwordResetToken.create({data:{userId:user.id,tokenHash:hashToken(raw),expiresAt:new Date(Date.now()+30*60*1000)}});const base=(process.env.APP_URL||process.env.FRONTEND_URL||'http://localhost:5173').replace(/\/$/,'');try{await sendPasswordResetEmail(user.email,`${base}/reset-password?token=${encodeURIComponent(raw)}`)}catch(e){console.error('Password reset email delivery failed:',e.message)}}res.json({message:'If an account exists for that email, a password-reset link will be sent.'})}catch(e){next(e)}});
app.post('/api/auth/password-reset/confirm',async(req,res,next)=>{try{const p=z.object({token:z.string().min(30).max(200),password:z.string().min(10).max(72)}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Token and a new password of at least 10 characters are required'});const record=await prisma.passwordResetToken.findUnique({where:{tokenHash:hashToken(p.data.token)}});if(!record||record.usedAt||record.expiresAt<=new Date())return res.status(400).json({error:'This reset link is invalid or expired'});const passwordHash=await bcrypt.hash(p.data.password,12);await prisma.$transaction(async tx=>{const claimed=await tx.passwordResetToken.updateMany({where:{id:record.id,usedAt:null,expiresAt:{gt:new Date()}},data:{usedAt:new Date()}});if(claimed.count!==1)throw new Error('Password reset token already used');await tx.user.update({where:{id:record.userId},data:{passwordHash}});await tx.refreshToken.updateMany({where:{userId:record.userId,revokedAt:null},data:{revokedAt:new Date()}})});res.json({message:'Password reset successful. Sign in with your new password.'})}catch(e){if(e.message==='Password reset token already used')return res.status(400).json({error:'This reset link is invalid or expired'});next(e)}});
app.get('/api/auth/google/url',async(req,res)=>{if(!process.env.GOOGLE_CLIENT_ID||!process.env.GOOGLE_CLIENT_SECRET||!process.env.GOOGLE_REDIRECT_URI)return res.status(503).json({error:'Google sign-in is not configured'});const state=makeOAuthState();const url=new URL('https://accounts.google.com/o/oauth2/v2/auth');url.searchParams.set('client_id',process.env.GOOGLE_CLIENT_ID);url.searchParams.set('redirect_uri',process.env.GOOGLE_REDIRECT_URI);url.searchParams.set('response_type','code');url.searchParams.set('scope','openid email profile');url.searchParams.set('state',state);url.searchParams.set('prompt','select_account');res.json({url:url.toString(),state})});
app.post('/api/auth/google/callback',async(req,res,next)=>{try{const p=z.object({code:z.string().min(1).max(4096),state:z.string().min(20).max(2000)}).safeParse(req.body);if(!p.success||!validOAuthState(p.data?.state))return res.status(400).json({error:'Google sign-in could not be verified. Please try again.'});if(!process.env.GOOGLE_CLIENT_ID||!process.env.GOOGLE_CLIENT_SECRET||!process.env.GOOGLE_REDIRECT_URI)return res.status(503).json({error:'Google sign-in is not configured'});const tokenResponse=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({code:p.data.code,client_id:process.env.GOOGLE_CLIENT_ID,client_secret:process.env.GOOGLE_CLIENT_SECRET,redirect_uri:process.env.GOOGLE_REDIRECT_URI,grant_type:'authorization_code'})});if(!tokenResponse.ok)return res.status(401).json({error:'Google sign-in failed. Please try again.'});const tokens=await tokenResponse.json();const infoResponse=await fetch('https://openidconnect.googleapis.com/v1/userinfo',{headers:{Authorization:`Bearer ${tokens.access_token}`}});if(!infoResponse.ok)return res.status(401).json({error:'Google sign-in failed. Please try again.'});const info=await infoResponse.json();if(!info.email||info.email_verified!==true)return res.status(401).json({error:'A verified Google email is required'});const email=String(info.email).toLowerCase();let user=await prisma.user.findUnique({where:{email}});if(!user){const rawBase=String(info.name||email.split('@')[0]).normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-zA-Z0-9_]/g,'_').replace(/^_+|_+$/g,'').slice(0,18).toLowerCase()||'learner';let username=rawBase;let suffix=1;while(await prisma.user.findUnique({where:{username}})){username=`${rawBase}_${suffix++}`.slice(0,24)}user=await prisma.user.create({data:{email,username,passwordHash:await bcrypt.hash(crypto.randomBytes(48).toString('base64url'),12),nativeLang:'English',targetLang:'Spanish',timezone:'Asia/Kolkata'}})}const t=tokenPair(user);await saveRefresh(user.id,t.refreshHash);await logEvent(user.id,'google_login');res.json({user:safeUser(user),accessToken:t.accessToken,refreshToken:t.refreshToken})}catch(e){next(e)}});
app.use('/api',requireAuth);
app.get('/api/me',async(req,res,next)=>{try{const user=await prisma.user.findUnique({where:{id:req.auth.sub}});if(!user)return res.status(404).json({error:'User not found'});res.json({user:safeUser(user)})}catch(e){next(e)}});
app.patch('/api/me',async(req,res,next)=>{
 try{const schema=z.object({username:z.string().trim().min(3).max(24).regex(/^[a-zA-Z0-9_]+$/).optional(),nativeLang:z.string().min(2).max(40).optional(),targetLang:z.string().min(2).max(40).optional(),dailyGoal:z.coerce.number().int().refine(v=>[5,10,20].includes(v)).optional(),timezone:z.string().max(80).refine(v=>{try{new Intl.DateTimeFormat('en-US',{timeZone:v});return true}catch{return false}},'Invalid timezone').optional()}).strict();
 const p=schema.safeParse(req.body);if(!p.success)return res.status(400).json({error:'Invalid profile fields'});
 const user=await prisma.user.update({where:{id:req.auth.sub},data:p.data});res.json({user:safeUser(user)});
 }catch(e){if(e.code==='P2002')return res.status(409).json({error:'Username already taken'});next(e)}
});
app.get('/api/me/export',async(req,res,next)=>{try{const id=req.auth.sub;const [user,completions,attempts,achievements,quests]=await Promise.all([prisma.user.findUnique({where:{id},select:{id:true,email:true,username:true,nativeLang:true,targetLang:true,dailyGoal:true,timezone:true,streakCount:true,bestStreak:true,xp:true,gems:true,createdAt:true}}),prisma.lessonCompletion.findMany({where:{userId:id},include:{lesson:{select:{title:true}}},orderBy:{completedAt:'desc'}}),prisma.exerciseHistory.findMany({where:{userId:id},include:{exercise:{select:{prompt:true}}},orderBy:{attemptedAt:'desc'},take:10000}),prisma.userAchievement.findMany({where:{userId:id},include:{achievement:true}}),prisma.questProgress.findMany({where:{userId:id},orderBy:{questDate:'desc'},take:1000})]);res.setHeader('Content-Disposition','attachment; filename="lingobloom-account-export.json"');res.json({exportedAt:new Date().toISOString(),user,completions,attempts,achievements,quests})}catch(e){next(e)}});
app.delete('/api/me',async(req,res,next)=>{try{const p=z.object({password:z.string().min(1).max(72)}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Password is required to delete the account'});const user=await prisma.user.findUnique({where:{id:req.auth.sub}});if(!user||!await bcrypt.compare(p.data.password,user.passwordHash))return res.status(401).json({error:'Password is incorrect'});await prisma.user.delete({where:{id:user.id}});res.status(204).end()}catch(e){next(e)}});
app.get('/api/courses',async(req,res,next)=>{try{res.json(await prisma.course.findMany({include:{skills:{orderBy:{rowPosition:'asc'},include:{lessons:{orderBy:{order:'asc'},select:{id:true,title:true,order:true,xpReward:true}}}}}}))}catch(e){next(e)}});
app.get('/api/courses/:id/skills',async(req,res,next)=>{
 try{const course=await prisma.course.findUnique({where:{id:req.params.id},include:{skills:{orderBy:[{rowPosition:'asc'},{colPosition:'asc'}],include:{lessons:{orderBy:{order:'asc'},select:{id:true,title:true,order:true,xpReward:true}}}}}});
 if(!course)return res.status(404).json({error:'Course not found'});
 const progress=await prisma.userSkillProgress.findMany({where:{userId:req.auth.sub,skillId:{in:course.skills.map(s=>s.id)}}});const map=new Map(progress.map(p=>[p.skillId,p]));
 res.json({course,skills:course.skills.map(s=>({...s,progress:map.get(s.id)||null,unlocked:s.rowPosition===0||course.skills.filter(p=>p.rowPosition===s.rowPosition-1).every(p=>(map.get(p.id)?.crownLevel||0)>=1)}))});
 }catch(e){next(e)}
});
app.get('/api/lessons/:id',async(req,res,next)=>{
 try{const lesson=await prisma.lesson.findUnique({where:{id:req.params.id},include:{skill:{include:{course:true}},vocabulary:true,exercises:{select:{id:true,type:true,prompt:true,audioUrl:true,options:true,difficulty:true}}}});
 if(!lesson)return res.status(404).json({error:'Lesson not found'});
 const skillProgress=await prisma.userSkillProgress.findUnique({where:{userId_skillId:{userId:req.auth.sub,skillId:lesson.skillId}}});
 if(!await lessonUnlocked(req.auth.sub,lesson.skill))return res.status(403).json({error:'Complete the previous skill to unlock this lesson'});
 const randomized=[...lesson.exercises].sort(()=>Math.random()-.5);
 res.json({id:lesson.id,title:lesson.title,content:lesson.content,vocabulary:lesson.vocabulary,skill:lesson.skill.title,course:lesson.skill.course.title,exercises:randomized,completedBefore:!!skillProgress});
 }catch(e){next(e)}
});
app.post('/api/exercises/:id/submit',async(req,res,next)=>{
 try{const p=submitSchema.safeParse(req.body);if(!p.success)return res.status(400).json({error:'Answer is required'});
 const exercise=await prisma.exercise.findUnique({where:{id:req.params.id},include:{lesson:{include:{skill:true}}}});if(!exercise)return res.status(404).json({error:'Exercise not found'});if(!await lessonUnlocked(req.auth.sub,exercise.lesson.skill))return res.status(403).json({error:'Complete the previous skill to unlock this lesson'});
 const accepted=[exercise.answer,...(Array.isArray(exercise.variants)?exercise.variants:[])].map(norm);
 const answer=norm(p.data.answer);const correct=accepted.includes(answer);
 await prisma.$transaction(async tx=>{
  await tx.exerciseHistory.create({data:{userId:req.auth.sub,exerciseId:exercise.id,isCorrect:correct,timeMs:p.data.timeMs||0}});
  if(!correct){const u=await tx.user.findUnique({where:{id:req.auth.sub},select:{hearts:true}});if((u?.hearts??0)>0)await tx.user.update({where:{id:req.auth.sub},data:{hearts:{decrement:1}}});}
  const existing=await tx.spacedRepetition.findUnique({where:{userId_exerciseId:{userId:req.auth.sub,exerciseId:exercise.id}}});
  const ease=correct?Math.min(3.5,(existing?.easeFactor||2.5)+((existing?.easeFactor||2.5)<2.5?.1:0)):Math.max(1.3,(existing?.easeFactor||2.5)-.3);
  const interval=correct?Math.max(1,(existing?.intervalDays||1)*ease):1;
  await tx.spacedRepetition.upsert({where:{userId_exerciseId:{userId:req.auth.sub,exerciseId:exercise.id}},create:{userId:req.auth.sub,exerciseId:exercise.id,easeFactor:ease,intervalDays:interval,nextReviewAt:new Date(Date.now()+interval*86400000),repetitions:correct?1:0},update:{easeFactor:ease,intervalDays:interval,nextReviewAt:new Date(Date.now()+interval*86400000),repetitions:correct?{increment:1}:0}});
 });
 const questUser=await prisma.user.findUnique({where:{id:req.auth.sub},select:{timezone:true}});await ensureQuests(req.auth.sub,questUser?.timezone||'Asia/Kolkata');
 if(correct){await prisma.questProgress.updateMany({where:{userId:req.auth.sub,questType:'CORRECT_STREAK',completed:false},data:{progress:{increment:1}}});await prisma.questProgress.updateMany({where:{userId:req.auth.sub,questType:'CORRECT_STREAK',completed:false,progress:{gte:5}},data:{completed:true}})}else{await prisma.questProgress.updateMany({where:{userId:req.auth.sub,questType:'CORRECT_STREAK',completed:false},data:{progress:0}})}
 await logEvent(req.auth.sub,'exercise_submit',{exerciseId:exercise.id,correct});
 res.json({is_correct:correct,correct_answer:exercise.answer,explanation:exercise.explanation,xp_earned:correct?1:0});
 }catch(e){next(e)}
});
app.post('/api/lessons/:id/complete',async(req,res,next)=>{
 try{const lesson=await prisma.lesson.findUnique({where:{id:req.params.id},include:{exercises:true,skill:{include:{lessons:{include:{exercises:true}}}}}});
 if(!lesson)return res.status(404).json({error:'Lesson not found'});
 if(!await lessonUnlocked(req.auth.sub,lesson.skill))return res.status(403).json({error:'Complete the previous skill to unlock this lesson'});
 if(lesson.exercises.length===0)return res.status(400).json({error:'This lesson has no exercises yet'});
 const prior=await prisma.lessonCompletion.findFirst({where:{userId:req.auth.sub,lessonId:lesson.id}});
 if(prior)return res.json({completed:true,alreadyCompleted:true,accuracy:prior.accuracy,xpEarned:0,gemsEarned:0,user:safeUser(await prisma.user.findUnique({where:{id:req.auth.sub}})),quests:await ensureQuests(req.auth.sub)});
 const exerciseIds=lesson.exercises.map(e=>e.id);
 const history=await prisma.exerciseHistory.findMany({where:{userId:req.auth.sub,exerciseId:{in:exerciseIds},attemptedAt:{gte:new Date(Date.now()-2*60*60*1000)}}});
 const unique=new Set(history.map(h=>h.exerciseId));
 if(unique.size<lesson.exercises.length)return res.status(400).json({error:'Answer every exercise in this lesson before completing'});
 const latestByExercise=new Map();for(const h of history.sort((a,b)=>b.attemptedAt-a.attemptedAt)){if(!latestByExercise.has(h.exerciseId))latestByExercise.set(h.exerciseId,h)}const finalAttempts=[...latestByExercise.values()];const correct=finalAttempts.filter(h=>h.isCorrect).length;const accuracy=finalAttempts.length?correct/finalAttempts.length:0;const perfect=accuracy===1;const xp=lesson.xpReward+(perfect?5:0);
 const updated=await prisma.$transaction(async tx=>{
  await tx.lessonCompletion.create({data:{userId:req.auth.sub,lessonId:lesson.id,accuracy,xpEarned:xp}});
  const u=await tx.user.findUnique({where:{id:req.auth.sub}});
  const streak=updateStreak(u);
  const user=await tx.user.update({where:{id:u.id},data:{...streak,xp:{increment:xp},weeklyXp:{increment:xp},gems:{increment:10},hearts:Math.min(5,u.hearts+1)}});
  const allLessons=lesson.skill.lessons.map(l=>l.id);
  const count=await tx.lessonCompletion.count({where:{userId:u.id,lessonId:{in:allLessons}}});
  const crown=Math.min(5,Math.max(1,Math.floor(count/Math.max(1,allLessons.length)*5)));
  await tx.userSkillProgress.upsert({where:{userId_skillId:{userId:u.id,skillId:lesson.skillId}},create:{userId:u.id,skillId:lesson.skillId,crownLevel:Math.max(1,crown),lastPracticed:new Date(),correctCount:correct,wrongCount:Math.max(0,finalAttempts.length-correct)},update:{crownLevel:Math.max(crown,1),lastPracticed:new Date(),correctCount:{increment:correct},wrongCount:{increment:Math.max(0,finalAttempts.length-correct)}}});
  return user;
 });
 const quests=await ensureQuests(updated.id,updated.timezone);
 await prisma.questProgress.updateMany({where:{userId:updated.id,questType:'LESSON',completed:false},data:{progress:{increment:1}}});
 await prisma.questProgress.updateMany({where:{userId:updated.id,questType:'XP',completed:false},data:{progress:{increment:xp}}});
 await prisma.questProgress.updateMany({where:{userId:updated.id,questType:'LESSON',completed:false,progress:{gte:1}},data:{completed:true}});
 await prisma.questProgress.updateMany({where:{userId:updated.id,questType:'XP',completed:false,progress:{gte:30}},data:{completed:true}});
 const achievementUser=await prisma.user.findUnique({where:{id:updated.id}});
 const completedTotal=await prisma.lessonCompletion.count({where:{userId:updated.id}});
 const masteredSkills=await prisma.userSkillProgress.count({where:{userId:updated.id,crownLevel:{gte:5}}});
 const achievementCodes=[];if(completedTotal>=1)achievementCodes.push('FIRST_LESSON');if(achievementUser.streakCount>=3)achievementCodes.push('STREAK_3');if(masteredSkills>=3)achievementCodes.push('SKILLS_3');if(achievementUser.gems>=100)achievementCodes.push('GEMS_100');
 if(achievementCodes.length){const records=await prisma.achievement.findMany({where:{code:{in:achievementCodes}},select:{id:true}});if(records.length)await prisma.userAchievement.createMany({data:records.map(a=>({userId:updated.id,achievementId:a.id})),skipDuplicates:true});}
 const refreshed=await prisma.user.findUnique({where:{id:updated.id}});
 await logEvent(updated.id,'lesson_complete',{lessonId:lesson.id,xp,accuracy});
 res.json({completed:true,accuracy,xpEarned:xp,gemsEarned:10,user:safeUser(refreshed),quests});
 }catch(e){if(e.code==='P2002'){const prior=await prisma.lessonCompletion.findFirst({where:{userId:req.auth.sub,lessonId:req.params.id}});if(prior)return res.json({completed:true,alreadyCompleted:true,accuracy:prior.accuracy,xpEarned:0,gemsEarned:0,user:safeUser(await prisma.user.findUnique({where:{id:req.auth.sub}})),quests:await ensureQuests(req.auth.sub)});}next(e)}
});
app.get('/api/profile',async(req,res,next)=>{
 try{const id=req.auth.sub;const [user,completed,progress,achievements,history]=await Promise.all([
  prisma.user.findUnique({where:{id}}),prisma.lessonCompletion.count({where:{userId:id}}),prisma.userSkillProgress.findMany({where:{userId:id},include:{skill:true}}),prisma.userAchievement.findMany({where:{userId:id},include:{achievement:true}}),prisma.exerciseHistory.findMany({where:{userId:id},select:{isCorrect:true}})
 ]);
 res.json({user:safeUser(user),completedLessons:completed,skills:progress,achievements:achievements.map(a=>({...a.achievement,unlockedAt:a.unlockedAt})),accuracy:history.length?history.filter(h=>h.isCorrect).length/history.length:0});
 }catch(e){next(e)}
});
app.get('/api/quests/today',async(req,res,next)=>{try{res.json(await ensureQuests(req.auth.sub,(await prisma.user.findUnique({where:{id:req.auth.sub}})).timezone))}catch(e){next(e)}});
const leagueTiers=['BRONZE','SILVER','GOLD','SAPPHIRE','RUBY','EMERALD','AMETHYST','PEARL','OBSIDIAN','DIAMOND'];
function utcWeekStart(date=new Date()){const d=new Date(date);d.setUTCHours(0,0,0,0);d.setUTCDate(d.getUTCDate()-((d.getUTCDay()+6)%7));return d}
async function ensureLeagueMembership(userId){const start=utcWeekStart();let user=await prisma.user.findUnique({where:{id:userId},include:{leagueGroup:true}});if(user.leagueGroupId&&user.leagueWeekStart&&user.leagueWeekStart.getTime()===start.getTime())return user;
 if(user.leagueGroup&&user.leagueGroup.weekStart<start){const group=user.leagueGroup;const members=await prisma.user.findMany({where:{leagueGroupId:group.id},select:{id:true,username:true}});if(members.length>=5){const scores=await prisma.lessonCompletion.groupBy({by:['userId'],where:{userId:{in:members.map(m=>m.id)},completedAt:{gte:group.weekStart,lt:start}},_sum:{xpEarned:true}});const map=new Map(scores.map(s=>[s.userId,s._sum.xpEarned||0]));const ranked=members.map(m=>({...m,xp:map.get(m.id)||0})).sort((a,b)=>b.xp-a.xp||a.username.localeCompare(b.username));const rank=ranked.findIndex(m=>m.id===user.id)+1;let tierIndex=leagueTiers.indexOf(group.tier);if(rank<=Math.max(1,Math.ceil(members.length*.1))&&tierIndex<leagueTiers.length-1)tierIndex++;else if(rank>members.length-Math.ceil(members.length*.2)&&tierIndex>0)tierIndex--;if(leagueTiers[tierIndex]!==user.leagueTier)user=await prisma.user.update({where:{id:user.id},data:{leagueTier:leagueTiers[tierIndex]}})}}
 let groups=await prisma.leagueGroup.findMany({where:{weekStart:start,tier:user.leagueTier},include:{_count:{select:{members:true}}},orderBy:{createdAt:'asc'}});let group=groups.find(g=>g._count.members<30);if(!group)group=await prisma.leagueGroup.create({data:{weekStart:start,tier:user.leagueTier}});return prisma.user.update({where:{id:user.id},data:{leagueGroupId:group.id,leagueWeekStart:start,weeklyXp:0},include:{leagueGroup:true}})}
app.get('/api/leagues/my-league',async(req,res,next)=>{try{const user=await ensureLeagueMembership(req.auth.sub);const members=await prisma.user.findMany({where:{leagueGroupId:user.leagueGroupId},select:{id:true,username:true,leagueTier:true}});const scores=await prisma.lessonCompletion.groupBy({by:['userId'],where:{userId:{in:members.map(m=>m.id)},completedAt:{gte:user.leagueWeekStart||utcWeekStart()}},_sum:{xpEarned:true}});const scoreMap=new Map(scores.map(x=>[x.userId,x._sum.xpEarned||0]));const leaderboard=members.map(m=>({...m,weeklyXp:scoreMap.get(m.id)||0})).sort((a,b)=>b.weeklyXp-a.weeklyXp||a.username.localeCompare(b.username)).map((m,i)=>({...m,rank:i+1,isMe:m.id===user.id}));res.json({league:user.leagueTier,groupId:user.leagueGroupId,weekStart:user.leagueWeekStart,leaderboard})}catch(e){next(e)}});
app.get('/api/reviews/due',async(req,res,next)=>{try{const items=await prisma.spacedRepetition.findMany({where:{userId:req.auth.sub,nextReviewAt:{lte:new Date()}},include:{exercise:{select:{id:true,type:true,prompt:true,audioUrl:true,options:true}}},take:30});res.json(items)}catch(e){next(e)}});
const canManageContent=async(userId)=>{const u=await prisma.user.findUnique({where:{id:userId},select:{isAdmin:true,isInstructor:true}});return Boolean(u?.isAdmin||u?.isInstructor)};
const canManageCourse=async(userId,courseId)=>{const u=await prisma.user.findUnique({where:{id:userId},select:{isAdmin:true,isInstructor:true}});if(u?.isAdmin)return true;if(!u?.isInstructor)return false;const c=await prisma.course.findUnique({where:{id:courseId},select:{createdById:true}});return c?.createdById===userId};
const canManageSkill=async(userId,skillId)=>{const s=await prisma.skill.findUnique({where:{id:skillId},select:{courseId:true}});return Boolean(s&&await canManageCourse(userId,s.courseId))};
const canManageLesson=async(userId,lessonId)=>{const l=await prisma.lesson.findUnique({where:{id:lessonId},select:{skill:{select:{courseId:true}}}});return Boolean(l&&await canManageCourse(userId,l.skill.courseId))};
const canManageExercise=async(userId,exerciseId)=>{const e=await prisma.exercise.findUnique({where:{id:exerciseId},select:{lesson:{select:{skill:{select:{courseId:true}}}}}});return Boolean(e&&await canManageCourse(userId,e.lesson.skill.courseId))};
const canManageVocabulary=async(userId,id)=>{const v=await prisma.vocabulary.findUnique({where:{id},select:{lesson:{select:{skill:{select:{courseId:true}}}}}});return Boolean(v&&await canManageCourse(userId,v.lesson.skill.courseId))};
app.get('/api/admin/users',async(req,res,next)=>{try{const u=await prisma.user.findUnique({where:{id:req.auth.sub},select:{isAdmin:true}});if(!u?.isAdmin)return res.status(403).json({error:'Administrator access required'});const users=await prisma.user.findMany({take:100,orderBy:{createdAt:'desc'},select:{id:true,email:true,username:true,isAdmin:true,isInstructor:true,createdAt:true,xp:true,streakCount:true}});res.json(users)}catch(e){next(e)}});
app.patch('/api/admin/users/:id/role',async(req,res,next)=>{try{const u=await prisma.user.findUnique({where:{id:req.auth.sub},select:{isAdmin:true}});if(!u?.isAdmin)return res.status(403).json({error:'Administrator access required'});if(req.params.id===req.auth.sub)return res.status(400).json({error:'You cannot change your own role'});const p=z.object({isAdmin:z.boolean().optional(),isInstructor:z.boolean().optional()}).strict().refine(x=>Object.keys(x).length>0).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Provide isAdmin and/or isInstructor as booleans'});const updated=await prisma.user.update({where:{id:req.params.id},data:p.data,select:{id:true,email:true,username:true,isAdmin:true,isInstructor:true}});res.json({user:updated})}catch(e){next(e)}});
app.get('/api/content/courses',async(req,res,next)=>{try{if(!await canManageContent(req.auth.sub))return res.status(403).json({error:'Instructor or administrator access required'});const u=await prisma.user.findUnique({where:{id:req.auth.sub},select:{isAdmin:true}});res.json(await prisma.course.findMany({where:u?.isAdmin?{}:{createdById:req.auth.sub},include:{skills:{include:{lessons:{include:{exercises:true,vocabulary:true},orderBy:{order:'asc'}}},orderBy:{rowPosition:'asc'}}}}))}catch(e){next(e)}});
app.post('/api/content/courses',async(req,res,next)=>{try{if(!await canManageContent(req.auth.sub))return res.status(403).json({error:'Instructor or administrator access required'});const p=z.object({title:z.string().trim().min(3).max(120),nativeLang:z.string().trim().min(2).max(40),targetLang:z.string().trim().min(2).max(40),description:z.string().trim().min(5).max(1000)}).strict().safeParse(req.body);if(!p.success)return res.status(400).json({error:'Invalid course fields'});res.status(201).json(await prisma.course.create({data:{...p.data,createdById:req.auth.sub}}))}catch(e){next(e)}});
app.patch('/api/content/courses/:id',async(req,res,next)=>{try{if(!await canManageCourse(req.auth.sub,req.params.id))return res.status(403).json({error:'Instructor or administrator access required'});const p=z.object({title:z.string().trim().min(3).max(120).optional(),nativeLang:z.string().trim().min(2).max(40).optional(),targetLang:z.string().trim().min(2).max(40).optional(),description:z.string().trim().min(5).max(1000).optional()}).strict().refine(x=>Object.keys(x).length>0).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Invalid course fields'});res.json(await prisma.course.update({where:{id:req.params.id},data:p.data}))}catch(e){next(e)}});
app.delete('/api/content/courses/:id',async(req,res,next)=>{try{const u=await prisma.user.findUnique({where:{id:req.auth.sub},select:{isAdmin:true}});if(!u?.isAdmin)return res.status(403).json({error:'Administrator access required'});await prisma.course.delete({where:{id:req.params.id}});res.status(204).end()}catch(e){next(e)}});
app.post('/api/content/courses/:courseId/skills',async(req,res,next)=>{try{if(!await canManageCourse(req.auth.sub,req.params.courseId))return res.status(403).json({error:'Instructor or administrator access required'});const p=z.object({title:z.string().trim().min(2).max(120),description:z.string().trim().min(3).max(1000),emoji:z.string().max(16).optional(),rowPosition:z.coerce.number().int().min(0).max(100),colPosition:z.coerce.number().int().min(0).max(20).optional()}).strict().safeParse(req.body);if(!p.success)return res.status(400).json({error:'Invalid skill fields'});res.status(201).json(await prisma.skill.create({data:{...p.data,courseId:req.params.courseId}}))}catch(e){next(e)}});
app.patch('/api/content/skills/:skillId',async(req,res,next)=>{try{if(!await canManageSkill(req.auth.sub,req.params.skillId))return res.status(403).json({error:'Instructor or administrator access required'});const p=z.object({title:z.string().trim().min(2).max(120).optional(),description:z.string().trim().min(3).max(1000).optional(),emoji:z.string().max(16).optional(),rowPosition:z.coerce.number().int().min(0).max(100).optional(),colPosition:z.coerce.number().int().min(0).max(20).optional()}).strict().refine(x=>Object.keys(x).length>0).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Invalid skill fields'});res.json(await prisma.skill.update({where:{id:req.params.skillId},data:p.data}))}catch(e){next(e)}});
app.delete('/api/content/skills/:skillId',async(req,res,next)=>{try{if(!await canManageSkill(req.auth.sub,req.params.skillId))return res.status(403).json({error:'Instructor or administrator access required'});await prisma.skill.delete({where:{id:req.params.skillId}});res.status(204).end()}catch(e){next(e)}});
app.post('/api/content/skills/:skillId/lessons',async(req,res,next)=>{try{if(!await canManageSkill(req.auth.sub,req.params.skillId))return res.status(403).json({error:'Instructor or administrator access required'});const p=z.object({title:z.string().trim().min(2).max(120),content:z.string().max(10000).default(''),order:z.coerce.number().int().min(0).max(1000),xpReward:z.coerce.number().int().min(1).max(100)}).strict().safeParse(req.body);if(!p.success)return res.status(400).json({error:'Invalid lesson fields'});res.status(201).json(await prisma.lesson.create({data:{...p.data,skillId:req.params.skillId}}))}catch(e){next(e)}});
app.patch('/api/content/lessons/:lessonId',async(req,res,next)=>{try{if(!await canManageLesson(req.auth.sub,req.params.lessonId))return res.status(403).json({error:'Instructor or administrator access required'});const p=z.object({title:z.string().trim().min(2).max(120).optional(),content:z.string().max(10000).optional(),order:z.coerce.number().int().min(0).max(1000).optional(),xpReward:z.coerce.number().int().min(1).max(100).optional()}).strict().refine(x=>Object.keys(x).length>0).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Invalid lesson fields'});res.json(await prisma.lesson.update({where:{id:req.params.lessonId},data:p.data}))}catch(e){next(e)}});
app.delete('/api/content/lessons/:lessonId',async(req,res,next)=>{try{if(!await canManageLesson(req.auth.sub,req.params.lessonId))return res.status(403).json({error:'Instructor or administrator access required'});await prisma.lesson.delete({where:{id:req.params.lessonId}});res.status(204).end()}catch(e){next(e)}});
app.post('/api/content/lessons/:lessonId/exercises',async(req,res,next)=>{try{if(!await canManageLesson(req.auth.sub,req.params.lessonId))return res.status(403).json({error:'Instructor or administrator access required'});const p=z.object({type:z.enum(['translation','listening','speaking','matching','fill_blank','type_answer']).default('translation'),prompt:z.string().trim().min(2).max(1000),audioUrl:z.string().url().max(2000).optional(),options:z.array(z.string().max(300)).max(20).optional(),answer:z.string().trim().min(1).max(500),variants:z.array(z.string().max(500)).max(20).optional(),explanation:z.string().max(2000).default(''),difficulty:z.coerce.number().int().min(1).max(5).default(1)}).strict().safeParse(req.body);if(!p.success)return res.status(400).json({error:'Invalid exercise fields'});res.status(201).json(await prisma.exercise.create({data:{...p.data,lessonId:req.params.lessonId}}))}catch(e){next(e)}});
app.patch('/api/content/exercises/:exerciseId',async(req,res,next)=>{try{if(!await canManageExercise(req.auth.sub,req.params.exerciseId))return res.status(403).json({error:'Instructor or administrator access required'});const p=z.object({type:z.enum(['translation','listening','speaking','matching','fill_blank','type_answer']).optional(),prompt:z.string().trim().min(2).max(1000).optional(),audioUrl:z.string().url().max(2000).nullable().optional(),options:z.array(z.string().max(300)).max(20).nullable().optional(),answer:z.string().trim().min(1).max(500).optional(),variants:z.array(z.string().max(500)).max(20).nullable().optional(),explanation:z.string().max(2000).optional(),difficulty:z.coerce.number().int().min(1).max(5).optional()}).strict().refine(x=>Object.keys(x).length>0).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Invalid exercise fields'});res.json(await prisma.exercise.update({where:{id:req.params.exerciseId},data:p.data}))}catch(e){next(e)}});
app.delete('/api/content/exercises/:exerciseId',async(req,res,next)=>{try{if(!await canManageExercise(req.auth.sub,req.params.exerciseId))return res.status(403).json({error:'Instructor or administrator access required'});await prisma.exercise.delete({where:{id:req.params.exerciseId}});res.status(204).end()}catch(e){next(e)}});
app.get('/api/lessons/:lessonId/vocabulary',async(req,res,next)=>{try{const lesson=await prisma.lesson.findUnique({where:{id:req.params.lessonId},include:{skill:true}});if(!lesson)return res.status(404).json({error:'Lesson not found'});if(!await lessonUnlocked(req.auth.sub,lesson.skill))return res.status(403).json({error:'Complete the previous skill to unlock this lesson'});res.json(await prisma.vocabulary.findMany({where:{lessonId:lesson.id},orderBy:{word:'asc'}}))}catch(e){next(e)}});
app.post('/api/content/lessons/:lessonId/vocabulary',async(req,res,next)=>{try{if(!await canManageLesson(req.auth.sub,req.params.lessonId))return res.status(403).json({error:'Instructor or administrator access required'});const p=z.object({word:z.string().trim().min(1).max(200),meaning:z.string().trim().min(1).max(500),example:z.string().max(1000).default(''),audioUrl:z.string().url().max(2000).optional()}).strict().safeParse(req.body);if(!p.success)return res.status(400).json({error:'Invalid vocabulary fields'});res.status(201).json(await prisma.vocabulary.create({data:{...p.data,lessonId:req.params.lessonId}}))}catch(e){next(e)}});
app.patch('/api/content/vocabulary/:id',async(req,res,next)=>{try{if(!await canManageVocabulary(req.auth.sub,req.params.id))return res.status(403).json({error:'Instructor or administrator access required'});const p=z.object({word:z.string().trim().min(1).max(200).optional(),meaning:z.string().trim().min(1).max(500).optional(),example:z.string().max(1000).optional(),audioUrl:z.string().url().max(2000).nullable().optional()}).strict().refine(x=>Object.keys(x).length>0).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Invalid vocabulary fields'});res.json(await prisma.vocabulary.update({where:{id:req.params.id},data:p.data}))}catch(e){next(e)}});
app.delete('/api/content/vocabulary/:id',async(req,res,next)=>{try{if(!await canManageVocabulary(req.auth.sub,req.params.id))return res.status(403).json({error:'Instructor or administrator access required'});await prisma.vocabulary.delete({where:{id:req.params.id}});res.status(204).end()}catch(e){next(e)}});
app.get('/api/admin/analytics',async(req,res,next)=>{
 try{const user=await prisma.user.findUnique({where:{id:req.auth.sub}});if(!user?.isAdmin)return res.status(403).json({error:'Administrator access required'});
 const since=new Date(Date.now()-30*86400000);const [users,lessons,events,totalAttempts,correctAttempts]=await Promise.all([prisma.user.count(),prisma.lessonCompletion.count({where:{completedAt:{gte:since}}}),prisma.userEvent.groupBy({by:['eventType'],_count:{_all:true},where:{createdAt:{gte:since}}}),prisma.exerciseHistory.count({where:{attemptedAt:{gte:since}}}),prisma.exerciseHistory.count({where:{attemptedAt:{gte:since},isCorrect:true}})]);res.json({totalUsers:users,lessonsLast30Days:lessons,eventsLast30Days:events,averageCorrectness:totalAttempts?correctAttempts/totalAttempts:0});
 }catch(e){next(e)}
});
app.use((req,res)=>res.status(404).json({error:'Route not found'}));
app.use((err,req,res,next)=>{console.error(err);if(res.headersSent)return next(err);res.status(500).json({error:process.env.NODE_ENV==='production'?'Internal server error':err.message||'Internal server error'})});
if(process.env.NODE_ENV!=='test'){
 const server=app.listen(port,'0.0.0.0',()=>console.log(`LingoBloom API listening on http://localhost:${port}`));
 async function shutdown(){server.close(async()=>{await prisma.$disconnect();process.exit(0)})}
 process.on('SIGINT',shutdown);process.on('SIGTERM',shutdown);
}
