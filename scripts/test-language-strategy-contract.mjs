import {catalogLanguageCapabilities} from '../backend/src/language-capabilities.js';
import {planLanguageVerificationStrategy,verificationGoals} from '../backend/src/language-verification-strategy.js';
import {languageRequirementTrace} from '../backend/src/language-requirement-trace.js';
const catalog=catalogLanguageCapabilities();
const plans=catalog.languages.flatMap(language=>Object.keys(verificationGoals).map(goal=>
  planLanguageVerificationStrategy({languageId:language.id,goal,revisionSha256:'a'.repeat(64)})));
console.log(JSON.stringify({catalog,plans,traces:catalog.languages.map(l=>languageRequirementTrace({languageId:l.id}))}));
