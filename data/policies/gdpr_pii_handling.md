---
framework: GDPR
document: GDPR principles for personal data handling
note: Synthetic training corpus paraphrasing public regulatory themes; not legal advice.
---

## GDPR-5-1-C - Data Minimisation

Personal data must be adequate, relevant, and limited to what is necessary for the purpose for which it is processed. A customer service or onboarding call should not collect a full payment card number, national identifier, or password unless the specific process requires it and the collection is proportionate. Representatives must not ask for extra identifiers "just in case" or retain them after the purpose is satisfied. Data minimisation is assessed against the stated purpose, not against what might be convenient later.

## GDPR-5-1-F - Integrity and Confidentiality

Personal data must be processed in a manner that ensures appropriate security, including protection against unauthorised or unlawful processing and against accidental loss, destruction, or damage. Passwords, card numbers, and government identifiers must never be read aloud, shared in chat, or written into free-text notes. Access must be role-based and logged. A representative who asks a customer to disclose a password, or who offers to record card details in an unprotected system, creates a confidentiality and integrity risk.

## GDPR-6-1 - Lawful Basis for Processing

Processing is lawful only if at least one lawful basis applies, such as consent, performance of a contract, or compliance with a legal obligation. The basis must be identified before collection and must be communicated to the data subject. Consent must be freely given, specific, informed, and unambiguous; it cannot be buried in unrelated terms or assumed from silence. Processing for a new purpose requires a compatible basis and, where required, a fresh consent.

## GDPR-32-1 - Security of Processing

Controllers and processors must implement technical and organisational measures appropriate to the risk, including encryption, confidentiality controls, resilience, and regular testing. Access to personal data must be limited to personnel who need it for the stated purpose. Logs must not contain raw personal data. A security incident involving unauthorised access must be contained, assessed, and documented. Storing raw identifiers in an LLM prompt, vector database, or application log is a security failure even if the system is otherwise access-controlled.

## GDPR-13-1 - Transparency and Notice

The data subject must receive concise, transparent, intelligible information about the identity of the controller, the purposes of processing, the lawful basis, recipients, retention, and rights. Notice must be provided at the time personal data is obtained. A script that hides a fee, a data transfer, or the use of a service provider is not transparent. The customer must be able to understand what will be done with the data without navigating unrelated legal text.

## GDPR-33-1 - Breach Notification

A personal data breach must be notified to the supervisory authority without undue delay and, where feasible, within 72 hours of awareness, unless the breach is unlikely to result in a risk to rights and freedoms. Affected data subjects must be informed when the breach is likely to result in a high risk. The organisation must document the facts, effects, and remedial action. A representative who discloses another customer's data, or who leaves identifiers in an unprotected channel, may trigger the breach-response process.
