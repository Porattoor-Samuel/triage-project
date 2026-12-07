"""All rule vocabularies live here so the rules can be tuned without touching logic.

EDIT TRUSTED_DOMAINS to your institution's real email domain(s).
"""

# Domains treated as "official". Used for (a) lowering the threat score slightly and
# (b) detecting look-alike domains such as "woxsen-edu.in".
# NOTE: a matching domain does NOT prove the sender is genuine (headers can be spoofed).
TRUSTED_DOMAINS = ["woxsen.edu.in"]

FREE_MAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com", "rediffmail.com",
    "proton.me", "protonmail.com", "icloud.com", "aol.com", "mail.com",
}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "is.gd", "rb.gy", "ow.ly", "shorturl.at"}
SUSPICIOUS_TLDS = {"xyz", "top", "click", "tk", "ml", "gq", "cf", "ga", "work", "loan", "zip", "country"}
SUSPICIOUS_ATTACHMENT_EXTENSIONS = {".xlsm", ".docm", ".iso", ".lnk", ".zip"}

# ---------------------------------------------------------------- threat vocab
PAYMENT_WORDS = [
    "registration fee", "processing fee", "security deposit", "refundable", "payment", "pay",
    "deposit", "transfer", "send money", "upi", "bank details", "gift card", "wire",
    "advance fee", "upfront fee", "processing charge", "wire transfer", "bank transfer",
    "transfer funds", "pay now", "pay the fee", "payment required", "pay to secure",
    "deposit to reserve", "release fee", "claim fee", "upi id",
]
URGENCY_WORDS = [
    "urgent", "urgently", "immediately", "act now", "last chance", "asap", "right away",
    "within 24 hours", "within 12 hours", "within 48 hours", "expires today", "final warning", "hurry",
    "action required immediately", "before midnight", "final notice", "final reminder",
    "deadline is today", "failure to respond", "will be disabled", "will be deactivated",
    "will be locked", "access expires", "temporary suspension", "respond within",
    "avoid account suspension", "avoid mailbox suspension",
]
TOO_GOOD_WORDS = [
    "guaranteed", "100% placement", "100% guaranteed", "no interview", "no experience needed",
    "earn from home", "lottery", "you have won", "selected without",
    "guaranteed job offer", "guaranteed internship", "guaranteed scholarship",
    "guaranteed admission", "selection without interview", "no interview required",
    "instant job offer", "claim your prize", "claim your reward", "earn money fast",
    "double your money", "zero experience required",
]
CREDENTIAL_WORDS = [
    "confirm your credentials", "enter your password", "enter password",
    "provide your password", "share your password", "send your password", "re-enter your password",
    "enter your otp", "provide your otp", "share your otp", "send your otp",
    "enter your one time password", "provide your one time password",
    "enter the verification code", "provide the verification code",
    "enter your security code", "provide your security code", "submit your credentials", "sign in to verify",
    "log in to verify", "login to verify", "sign in to restore access",
    "log in to restore access", "enter cvv", "enter your cvv", "provide cvv",
    "provide your cvv", "enter your pin", "provide your pin", "share your pin",
    "scan the qr code and sign in", "scan qr code and sign in",
    "sign in now to avoid account suspension",
]
OFFICIAL_CLAIMS = [
    "placement cell", "examination cell", "exam cell", "registrar", "university", "dean",
    "head of department", "hod", "admin office", "college administration", "principal",
]

# ------------------------------------------------------------- priority vocab
# A trailing "*" means "any word starting with this stem".
CRITICAL_PRIORITY_WORDS = [
    "internal marks", "internal assessment marks", "marks for internal assessment",
    "internal assessment result", "internal marks release", "internal marks published",
    "internal marks correction", "grade appeal deadline", "answer script revaluation deadline",
]
HIGH_PRIORITY_WORDS = [
    "exam*", "hall ticket", "admit card", "end-semester", "mid-semester", "timetable", "datesheet",
    "last date", "deadline", "registration closes", "placement drive", "interview", "shortlisted",
    "result*", "fee due", "mandatory", "attendance shortage", "detained", "viva",
    "assignment deadline", "submission deadline", "course registration deadline",
    "scholarship deadline", "tuition due", "fee deadline", "interview schedule",
    "application closes", "registration deadline", "attendance warning", "exam tomorrow",
    "exam today", "project submission", "thesis submission", "payment deadline",
    "offer acceptance deadline", "hostel allotment deadline", "course add/drop deadline",
]
URGENCY_PRIORITY_WORDS = [
    "urgent*", "immediately", "asap", "action required", "reminder", "last chance",
    "important", "within", "respond by", "due today", "due tomorrow", "final reminder",
    "deadline approaching", "submission closes", "registration closes soon",
]
LOW_PRIORITY_WORDS = [
    "newsletter", "unsubscribe", "weekly digest", "digest", "promotion*", "discount",
    "no action required", "fyi", "for your information", "monthly roundup",
    "event recap", "product update", "marketing update", "no reply needed",
    "for information only", "promotional offer",
]

# ----------------------------------------------------------------- topic vocab
TOPICS = {
    "Academics": [
        "exam*", "timetable", "hall ticket", "assignment*", "syllabus", "lecture*", "class*", "semester",
        "faculty", "course*", "grade*", "marks", "result*", "lab", "quiz*", "attendance", "professor",
        "internal assessment", "viva", "datesheet", "academic*",
        "course materials", "lecture notes", "lab report", "exam results", "exam hall",
        "course registration", "academic calendar", "assignment submission", "coursework",
        "office hours", "class schedule", "midterm*", "final exam", "thesis submission",
    ],
    "Internship/Placement": [
        "internship*", "placement*", "recruit*", "drive", "job*", "offer letter", "stipend", "interview*",
        "resume", "hiring", "shortlisted", "career*", "ctc", "offer",
        "campus recruitment", "recruitment drive", "job fair", "career fair",
        "pre-placement talk", "job offer", "internship offer", "career services",
        "resume submission", "job opening", "campus hiring",
    ],
    "Hostel": [
        "hostel*", "warden", "mess", "room*", "laundry", "curfew", "roommate*",
        "accommodation", "inmate*", "hostel allotment", "room allotment",
        "room allocation", "hostel fee", "mess menu", "mess bill", "curfew timing",
        "hostel leave", "residence hall", "dormitory", "hostel inspection",
    ],
    "Clubs/Events": [
        "club*", "event*", "fest", "festival", "workshop*", "hackathon*", "competition*", "seminar*",
        "cultural", "sports", "volunteer*", "society", "concert", "webinar*", "meetup",
        "student club", "student society", "cultural fest", "tech fest",
        "event registration", "event venue", "guest lecture", "sports meet",
        "orientation program", "campus event", "fest registration", "audition*",
    ],
    "Administrative": [
        "fee", "fees", "scholarship*", "certificate*", "id card", "bonafide", "library", "transport",
        "office", "registrar", "admission*", "document*", "form", "enrolment", "enrollment", "refund*", "transcript",
        "tuition fee", "fee receipt", "financial aid", "student id card",
        "identity card", "no objection certificate", "official transcript",
        "document verification", "admission form", "student records", "bus pass",
        "transport pass", "library fine", "fee refund", "scholarship application",
    ],
}

# --------------------------------------------------------------- timetable vocab
EXAM_TERMS = ["exam*", "examination*", "test", "paper", "viva", "end-semester", "mid-semester"]
SCHEDULE_TERMS = ["timetable", "time table", "datesheet", "date sheet", "schedule*", "rescheduled", "postponed", "preponed", "revised"]
REVISION_TERMS = ["rescheduled", "postponed", "preponed", "revised", "shifted", "changed", "updated schedule"]

# ------------------------------------------------------------------- thresholds
THREAT_SUSPICIOUS = 5
THREAT_CAUTION = 2
PRIORITY_HIGH = 3
PRIORITY_LOW = -1
TOPIC_MIN_SCORE = 2  # one weak body keyword alone is not enough to name a topic
