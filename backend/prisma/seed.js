import 'dotenv/config';
import bcrypt from 'bcryptjs';
import {PrismaClient} from '@prisma/client';
import {courseSeed} from '../src/content.js';
import {spanishTeluguCourseSeed} from '../src/spanish-telugu-content.js';
import {spanishHindiCourseSeed} from '../src/spanish-hindi-content.js';
import {hindiCourseSeed} from '../src/hindi-content.js';
import {hindiTeluguCourseSeed} from '../src/hindi-telugu-content.js';
import {hindiNativeCourseSeed} from '../src/hindi-native-content.js';
import {frenchCourseSeed} from '../src/french-content.js';
import {frenchHindiCourseSeed} from '../src/french-hindi-content.js';
import {frenchTeluguCourseSeed} from '../src/french-telugu-content.js';
import {englishCourseSeed} from '../src/english-content.js';
import {englishHindiCourseSeed} from '../src/english-hindi-content.js';
import {englishTeluguCourseSeed} from '../src/english-telugu-content.js';
const prisma=new PrismaClient();
async function main(){
 const courses = [
  {id:'spanish-english-course',title:'Spanish for everyday life',nativeLang:'English',targetLang:'Spanish',description:'Bite-sized lessons for everyday Spanish.',content:courseSeed},
  {id:'hindi-english-course',title:'Hindi for everyday life',nativeLang:'English',targetLang:'Hindi',description:'Bite-sized lessons for everyday Hindi.',content:hindiCourseSeed},
  {id:'french-english-course',title:'French for everyday life',nativeLang:'English',targetLang:'French',description:'Beginner French vocabulary and conversation.',content:frenchCourseSeed},
  {id:'english-english-course',title:'English skills builder',nativeLang:'English',targetLang:'English',description:'Improve English grammar, vocabulary and reading.',content:englishCourseSeed},

  {id:'spanish-telugu-course',title:'Spanish for Telugu speakers',nativeLang:'Telugu',targetLang:'Spanish',description:'Learn practical Spanish with Telugu as your native language.',content:spanishTeluguCourseSeed},
  {id:'hindi-telugu-course',title:'Hindi for Telugu speakers',nativeLang:'Telugu',targetLang:'Hindi',description:'Learn practical Hindi with Telugu as your native language.',content:hindiTeluguCourseSeed},
  {id:'french-telugu-course',title:'French for Telugu speakers',nativeLang:'Telugu',targetLang:'French',description:'Learn practical French with Telugu as your native language.',content:frenchTeluguCourseSeed},
  {id:'english-telugu-course',title:'English for Telugu speakers',nativeLang:'Telugu',targetLang:'English',description:'Build English grammar, vocabulary and reading skills.',content:englishTeluguCourseSeed},

  {id:'spanish-hindi-course',title:'Spanish for Hindi speakers',nativeLang:'Hindi',targetLang:'Spanish',description:'Learn practical Spanish with Hindi as your native language.',content:spanishHindiCourseSeed},
  {id:'english-hindi-course',title:'English for Hindi speakers',nativeLang:'Hindi',targetLang:'English',description:'Build English grammar, vocabulary and reading skills.',content:englishHindiCourseSeed},
  {id:'french-hindi-course',title:'French for Hindi speakers',nativeLang:'Hindi',targetLang:'French',description:'Learn practical French with Hindi as your native language.',content:frenchHindiCourseSeed},
  {id:'hindi-hindi-course',title:'Hindi grammar and reading',nativeLang:'Hindi',targetLang:'Hindi',description:'Strengthen Hindi vocabulary, grammar, reading and sentence construction.',content:hindiNativeCourseSeed}
 ]

 for (const config of courses) {
  const course = await prisma.course.upsert({
   where: { id: config.id },
   create: {
    id: config.id,
    title: config.title,
    nativeLang: config.nativeLang,
    targetLang: config.targetLang,
    description: config.description
   },
   update: {
    title: config.title,
    description: config.description,
    nativeLang: config.nativeLang,
    targetLang: config.targetLang
   }
  });

  for (let i = 0; i < config.content.length; i++) {
   const skillData = config.content[i];
   const skill = await prisma.skill.upsert({
    where: {
     courseId_rowPosition_colPosition: {
      courseId: course.id,
      rowPosition: i,
      colPosition: 0
     }
    },
    create: {
     courseId: course.id,
     rowPosition: i,
     colPosition: 0,
     title: skillData.title,
     description: skillData.description,
     emoji: skillData.emoji
    },
    update: {
     title: skillData.title,
     description: skillData.description,
     emoji: skillData.emoji
    }
   });

   for (let j = 0; j < skillData.lessons.length; j++) {
    const lessonData = skillData.lessons[j];
    const lesson = await prisma.lesson.upsert({
     where: {
      skillId_order: {
       skillId: skill.id,
       order: j
      }
     },
     create: {
      skillId: skill.id,
      order: j,
      title: lessonData.title,
      xpReward: 10
     },
     update: {
      title: lessonData.title
     }
    });

    // Remove obsolete questions only from the explicitly localized courses.
    if (['hindi-hindi-course', 'spanish-hindi-course', 'english-hindi-course', 'french-hindi-course', 'spanish-telugu-course', 'hindi-telugu-course', 'french-telugu-course', 'english-telugu-course'].includes(config.id)) {
     const expectedPrompts = lessonData.exercises.map(exercise => exercise[0]);
     await prisma.exercise.deleteMany({
      where: {
       lessonId: lesson.id,
       prompt: { notIn: expectedPrompts }
      }
     });
    }

    for (const exerciseData of lessonData.exercises) {
     const [prompt, answer, options, explanation] = exerciseData;
     const found = await prisma.exercise.findFirst({
      where: { lessonId: lesson.id, prompt }
     });

     if (found) {
      await prisma.exercise.update({
       where: { id: found.id },
       data: { answer, options, explanation, type: 'translation' }
      });
     } else {
      await prisma.exercise.create({
       data: {
        lessonId: lesson.id,
        type: 'translation',
        prompt,
        answer,
        options,
        explanation,
        difficulty: 1
       }
      });
     }
    }
   }
  }
 }
 const achievements=[
  ['FIRST_LESSON','First steps','Complete your first lesson','🌅'],
  ['STREAK_3','On a roll','Reach a 3-day streak','🔥'],
  ['SKILLS_3','Skill builder','Complete three skills','⭐'],
  ['GEMS_100','Gem collector','Collect 100 gems','💎']
 ];
 for(const [code,title,description,icon] of achievements)await prisma.achievement.upsert({where:{code},create:{code,title,description,icon},update:{title,description,icon}});
 const adminEmail=process.env.SEED_ADMIN_EMAIL;
 const adminPassword=process.env.SEED_ADMIN_PASSWORD;
 if(adminEmail&&adminPassword&&adminPassword.length>=12){
  await prisma.user.upsert({where:{email:adminEmail.toLowerCase()},create:{email:adminEmail.toLowerCase(),username:'admin_'+adminEmail.split('@')[0].replace(/[^a-zA-Z0-9_]/g,'').slice(0,15),passwordHash:await bcrypt.hash(adminPassword,12),isAdmin:true},update:{isAdmin:true}});
  console.log('Admin user created/updated from SEED_ADMIN_* env values.');
 }
 console.log('Seed complete.');
}
main().catch(e=>{console.error(e);process.exit(1)}).finally(()=>prisma.$disconnect());
