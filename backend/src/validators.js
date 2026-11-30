import {z} from 'zod';
export const signupSchema=z.object({
 email:z.string().email().max(254),
 username:z.string().trim().min(3).max(24).regex(/^[a-zA-Z0-9_]+$/),
 password:z.string().min(10).max(72),
 nativeLang:z.string().trim().min(2).max(40).optional(),
 targetLang:z.string().trim().min(2).max(40).optional(),
 dailyGoal:z.coerce.number().int().refine(v=>[5,10,20].includes(v)).optional(),
 timezone:z.string().max(80).refine(v=>{try{new Intl.DateTimeFormat('en-US',{timeZone:v});return true}catch{return false}},'Invalid timezone').optional()
});
export const loginSchema=z.object({email:z.string().email().max(254),password:z.string().min(1).max(72)});
export const submitSchema=z.object({answer:z.string().max(500),timeMs:z.coerce.number().int().min(0).max(3600000).optional()});
