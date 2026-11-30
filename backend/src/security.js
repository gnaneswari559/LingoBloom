import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
export function signAccess(user) {
  return jwt.sign({sub:user.id,email:user.email,username:user.username},process.env.JWT_ACCESS_SECRET,{expiresIn:`${process.env.ACCESS_TOKEN_MINUTES||15}m`,issuer:'lingobloom-api',audience:'lingobloom-client'});
}
export function signRefresh(user) {
  const token=crypto.randomBytes(48).toString('base64url');
  return {token,hash:hashToken(token)};
}
export function hashToken(token){return crypto.createHmac('sha256',process.env.JWT_REFRESH_SECRET||'development-only-change-me').update(token).digest('hex')}
export function requireAuth(req,res,next){
  const header=req.headers.authorization||'';
  const token=header.startsWith('Bearer ')?header.slice(7):null;
  if(!token)return res.status(401).json({error:'Authentication required'});
  try{req.auth=jwt.verify(token,process.env.JWT_ACCESS_SECRET,{issuer:'lingobloom-api',audience:'lingobloom-client'});next()}
  catch{return res.status(401).json({error:'Access token is invalid or expired'})}
}
export function requireAdmin(req,res,next){if(!req.user?.isAdmin)return res.status(403).json({error:'Administrator access required'});next()}
