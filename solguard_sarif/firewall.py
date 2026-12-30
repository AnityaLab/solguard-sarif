"""Offline AI-agent Solana secret egress redactor and SPL/USDC pre-flight transaction policy gate."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Well-known Solana program and mint IDs (informational constants; zero network access).
SYSTEM_PROGRAM_ID = "11111111111111111111111111111111"
SPL_TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ASSOCIATED_TOKEN_PROGRAM_ID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
COMPUTE_BUDGET_PROGRAM_ID = "ComputeBudget111111111111111111111111111111"
MAINNET_USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
DEVNET_USDC_MINT = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"

# Verified subset of standard BIP-39 English words (every word is in the official BIP-39 English wordlist).
BIP39_WORDS = frozenset({
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse",
    "access", "accident", "account", "accuse", "achieve", "acid", "acoustic", "acquire", "across", "act",
    "action", "actor", "actress", "actual", "adapt", "add", "addict", "address", "adjust", "admit",
    "adult", "advance", "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album", "alcohol", "alert",
    "alien", "all", "alley", "allow", "almost", "alone", "alpha", "already", "also", "alter",
    "always", "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger",
    "angle", "angry", "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april", "arch", "arctic",
    "area", "arena", "argue", "arm", "armed", "armor", "army", "around", "arrange", "arrest",
    "arrive", "arrow", "art", "artefact", "artist", "artwork", "ask", "aspect", "assault", "asset",
    "assist", "assume", "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado", "avoid", "awake",
    "aware", "away", "awesome", "awful", "awkward", "axis", "baby", "bachelor", "bacon", "badge",
    "bag", "balance", "balcony", "ball", "bamboo", "banana", "banner", "bar", "barely", "bargain",
    "barrel", "base", "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt", "bench", "benefit",
    "best", "betray", "better", "between", "beyond", "bicycle", "bid", "bike", "bind", "biology",
    "bird", "birth", "bitter", "black", "blade", "blame", "blanket", "blast", "bleak", "bless",
    "blind", "blood", "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
    "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring", "borrow", "boss",
    "bottom", "bounce", "box", "boy", "bracket", "brain", "brand", "brass", "brave", "bread",
    "breeze", "brick", "bridge", "brief", "bright", "bring", "brisk", "broccoli", "broken", "bronze",
    "broom", "brother", "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb",
    "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus", "business", "busy",
    "butter", "buyer", "buzz", "cabbage", "cabin", "cable", "cactus", "cage", "cake", "call",
    "calm", "camera", "camp", "can", "canal", "cancel", "candy", "cannon", "canoe", "canvas",
    "canyon", "capable", "capital", "captain", "car", "carbon", "card", "cargo", "carpet", "carry",
    "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog", "catch", "category",
    "cattle", "caught", "cause", "caution", "cave", "ceiling", "celery", "cement", "census", "century",
    "cereal", "certain", "chair", "chalk", "champion", "change", "chaos", "chapter", "charge", "chase",
    "chat", "cheap", "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar", "cinnamon", "circle",
    "citizen", "city", "civil", "claim", "clap", "clarify", "claw", "clay", "clean", "clerk",
    "clever", "click", "client", "cliff", "climb", "clinic", "clip", "clock", "clog", "close",
    "cloth", "cloud", "clown", "club", "clump", "cluster", "clutch", "coach", "coast", "coconut",
    "code", "coffee", "coil", "coin", "collect", "color", "column", "combine", "come", "comfort",
    "comic", "common", "company", "concert", "conduct", "confirm", "congress", "connect", "consider", "control",
    "convince", "cook", "cool", "copper", "copy", "coral", "core", "corn", "correct", "cost",
    "cotton", "couch", "country", "couple", "course", "cousin", "cover", "coyote", "crack", "cradle",
    "craft", "cram", "crane", "crash", "crater", "crawl", "crazy", "cream", "credit", "creek",
    "crew", "cricket", "crime", "crisp", "critic", "crop", "cross", "crouch", "crowd", "crucial",
    "cruel", "cruise", "crumble", "crunch", "crush", "cry", "crystal", "cube", "culture", "cup",
    "cupboard", "curious", "current", "curtain", "curve", "cushion", "custom", "cute", "cycle", "dad",
    "damage", "damp", "dance", "danger", "daring", "dash", "daughter", "dawn", "day", "deal",
    "debate", "debris", "decade", "december", "decide", "decline", "decorate", "decrease", "deer", "defense",
    "define", "defy", "degree", "delay", "deliver", "demand", "demise", "denial", "dentist", "deny",
    "depart", "depend", "deposit", "depth", "deputy", "derive", "describe", "desert", "design", "desk",
    "despair", "destroy", "detail", "detect", "develop", "device", "devote", "diagram", "dial", "diamond",
    "diary", "dice", "diesel", "diet", "differ", "digital", "dignity", "dilemma", "dinner", "dinosaur",
    "direct", "dirt", "disagree", "discover", "disease", "dish", "dismiss", "disorder", "display", "distance",
    "divert", "divide", "divorce", "dizzy", "doctor", "document", "dog", "doll", "dolphin", "domain",
    "donate", "donkey", "donor", "door", "dose", "double", "dove", "draft", "dragon", "drama",
    "drastic", "draw", "dream", "dress", "drift", "drill", "drink", "drip", "drive", "drop",
    "drum", "dry", "duck", "dumb", "dune", "during", "dust", "dutch", "duty", "dwarf",
    "dynamic", "eager", "eagle", "early", "earn", "earth", "easily", "east", "easy", "echo",
    "ecology", "economy", "edge", "edit", "educate", "effort", "egg", "eight", "either", "elbow",
    "elder", "electric", "elegant", "element", "elephant", "elevator", "elite", "else", "embark", "embody",
    "embrace", "emerge", "emotion", "employ", "empower", "empty", "enable", "enact", "end", "endless",
    "endorse", "enemy", "energy", "enforce", "engage", "engine", "enhance", "enjoy", "enlist", "enough",
    "enrich", "enroll", "ensure", "enter", "entire", "entry", "envelope", "episode", "equal", "equip",
    "era", "erase", "erode", "erosion", "error", "erupt", "escape", "essay", "essence", "estate",
    "eternal", "ethics", "evidence", "evil", "evoke", "evolve", "exact", "example", "excess", "exchange",
    "excite", "exclude", "excuse", "execute", "exercise", "exhaust", "exhibit", "exile", "exist", "exit",
    "exotic", "expand", "expect", "expire", "explain", "expose", "express", "extend", "extra", "eye",
    "eyebrow", "fabric", "face", "faculty", "fade", "faint", "faith", "fall", "false", "fame",
    "family", "famous", "fan", "fancy", "fantasy", "farm", "fashion", "fat", "fatal", "father",
    "fatigue", "fault", "favorite", "feature", "february", "federal", "fee", "feed", "feel", "female",
    "fence", "festival", "fetch", "fever", "few", "fiber", "fiction", "field", "figure", "file",
    "film", "filter", "final", "find", "fine", "finger", "finish", "fire", "firm", "first",
    "fiscal", "fish", "fit", "fitness", "fix", "flag", "flame", "flash", "flat", "flavor",
    "flee", "flight", "flip", "float", "flock", "floor", "flower", "fluid", "flush", "fly",
    "foam", "focus", "fog", "foil", "fold", "follow", "food", "foot", "force", "forest",
    "forget", "fork", "fortune", "forum", "forward", "fossil", "foster", "found", "fox", "fragile",
    "frame", "frequent", "fresh", "friend", "fringe", "frog", "front", "frost", "frown", "frozen",
    "fruit", "fuel", "fun", "funny", "furnace", "fury", "future", "gadget", "gain", "galaxy",
    "gallery", "game", "gap", "garage", "garbage", "garden", "garlic", "garment", "gas", "gasp",
    "gate", "gather", "gauge", "gaze", "general", "genius", "genre", "gentle", "genuine", "gesture",
    "ghost", "giant", "gift", "giggle", "ginger", "giraffe", "girl", "give", "glad", "glance",
    "glare", "glass", "glide", "glimpse", "globe", "gloom", "glory", "glove", "glow", "glue",
    "goat", "goddess", "gold", "good", "goose", "gorilla", "gospel", "gossip", "govern", "gown",
    "grab", "grace", "grain", "grant", "grape", "grass", "gravity", "great", "green", "grid",
    "grief", "grit", "grocery", "group", "grow", "grunt", "guard", "guess", "guide", "guilt",
    "guitar", "gun", "gym", "habit", "hair", "half", "hammer", "hamster", "hand", "happy",
    "harbor", "hard", "harsh", "harvest", "hat", "have", "hawk", "hazard", "head", "health",
    "heart", "heavy", "hedgehog", "height", "hello", "helmet", "help", "hen", "hero", "hidden",
    "high", "hill", "hint", "hip", "hire", "history", "hobby", "hockey", "hold", "hole",
    "holiday", "hollow", "home", "honey", "hood", "hope", "horn", "horror", "horse", "hospital",
    "host", "hotel", "hour", "hover", "hub", "huge", "human", "humble", "humor", "hundred",
    "hungry", "hunt", "hurdle", "hurry", "hurt", "husband", "hybrid", "ice", "icon", "idea",
    "identify", "idle", "ignore", "ill", "illegal", "illness", "image", "imitate", "immense", "immune",
    "impact", "impose", "improve", "impulse", "inch", "include", "income", "increase", "index", "indicate",
    "indoor", "industry", "infant", "inflict", "inform", "inhale", "inherit", "initial", "inject", "injury",
    "inmate", "inner", "innocent", "input", "inquiry", "insane", "insect", "inside", "inspire", "install",
    "intact", "interest", "into", "invest", "invite", "involve", "iron", "island", "isolate", "issue",
    "item", "ivory", "jacket", "jaguar", "jar", "jazz", "jealous", "jeans", "jelly", "jewel",
    "job", "join", "joke", "journey", "joy", "judge", "juice", "jump", "jungle", "junior",
    "junk", "just", "kangaroo", "keen", "keep", "ketchup", "key", "kick", "kid", "kidney",
    "kind", "kingdom", "kiss", "kit", "kitchen", "kite", "kitten", "kiwi", "knee", "knife",
    "knock", "know", "lab", "label", "labor", "ladder", "lady", "lake", "lamp", "language",
    "laptop", "large", "later", "latin", "laugh", "laundry", "lava", "law", "lawn", "lawsuit",
    "layer", "lazy", "leader", "leaf", "learn", "leave", "lecture", "left", "leg", "legal",
    "legend", "leisure", "lemon", "lend", "length", "lens", "leopard", "lesson", "letter", "level",
    "liar", "liberty", "library", "license", "life", "lift", "light", "like", "limb", "limit",
    "link", "lion", "liquid", "list", "little", "live", "lizard", "load", "loan", "lobster",
    "local", "lock", "logic", "lonely", "long", "loop", "lottery", "loud", "lounge", "love",
    "loyal", "lucky", "luggage", "lumber", "lunar", "lunch", "luxury", "lyrics", "machine", "mad",
    "magic", "magnet", "maid", "mail", "main", "major", "make", "mammal", "man", "manage",
    "mandate", "mango", "mansion", "manual", "maple", "marble", "march", "margin", "marine", "market",
    "marriage", "mask", "mass", "master", "match", "material", "math", "matrix", "matter", "maximum",
    "maze", "meadow", "mean", "measure", "meat", "mechanic", "medal", "media", "melody", "melt",
    "member", "memory", "mention", "menu", "mercy", "merge", "merit", "merry", "mesh", "message",
    "metal", "method", "middle", "midnight", "milk", "million", "mimic", "mind", "minimum", "minor",
    "minute", "miracle", "mirror", "misery", "miss", "mistake", "mix", "mixed", "mixture", "mobile",
    "model", "modify", "mom", "moment", "monitor", "monkey", "monster", "month", "moon", "moral",
    "more", "morning", "mosquito", "mother", "motion", "motor", "mountain", "mouse", "move", "movie",
    "much", "muffin", "mule", "multiply", "muscle", "museum", "mushroom", "music", "must", "mutual",
    "myself", "mystery", "myth", "naive", "name", "napkin", "narrow", "nasty", "nation", "nature",
    "near", "neck", "need", "negative", "neglect", "neither", "nephew", "nerve", "nest", "net",
    "network", "neutral", "never", "news", "next", "nice", "night", "noble", "noise", "nominee",
    "noodle", "normal", "north", "nose", "notable", "note", "nothing", "notice", "novel", "now",
    "nuclear", "number", "nurse", "nut", "oak", "obey", "object", "oblige", "obscure", "observe",
    "obtain", "obvious", "occur", "ocean", "october", "odor", "off", "offer", "office", "often",
    "oil", "okay", "old", "olive", "olympic", "omit", "once", "one", "onion", "online",
    "only", "open", "opera", "opinion", "oppose", "option", "orange", "orbit", "orchard", "order",
    "ordinary", "organ", "orient", "original", "orphan", "ostrich", "other", "outdoor", "outer", "output",
    "outside", "oval", "oven", "over", "own", "owner", "oxygen", "oyster", "ozone", "pact",
    "paddle", "page", "pair", "palace", "palm", "panda", "panel", "panic", "panther", "paper",
    "parade", "parent", "park", "parrot", "party", "pass", "patch", "path", "patient", "patrol",
    "pattern", "pause", "pave", "payment", "peace", "peanut", "pear", "peasant", "pelican", "pen",
    "penalty", "pencil", "people", "pepper", "perfect", "permit", "person", "pet", "phone", "photo",
    "phrase", "physical", "piano", "picnic", "picture", "piece", "pig", "pigeon", "pill", "pilot",
    "pink", "pioneer", "pipe", "pistol", "pitch", "pizza", "place", "planet", "plastic", "plate",
    "play", "please", "pledge", "pluck", "plug", "plunge", "poem", "poet", "point", "polar",
    "pole", "police", "pond", "pony", "pool", "popular", "portion", "position", "possible", "post",
    "potato", "pottery", "poverty", "powder", "power", "practice", "praise", "predict", "prefer", "prepare",
    "present", "pretty", "prevent", "price", "pride", "primary", "print", "priority", "prison", "private",
    "prize", "problem", "process", "produce", "profit", "program", "project", "promote", "proof", "property",
    "prosper", "protect", "proud", "provide", "public", "pudding", "pull", "pulp", "pulse", "pumpkin",
    "punch", "pupil", "puppy", "purchase", "purity", "purpose", "purse", "push", "put", "puzzle",
    "pyramid", "quality", "quantum", "quarter", "question", "quick", "quit", "quiz", "quote", "rabbit",
    "raccoon", "race", "rack", "radar", "radio", "rail", "rain", "raise", "rally", "ramp",
    "ranch", "random", "range", "rapid", "rare", "rate", "rather", "raven", "raw", "razor",
    "ready", "real", "reason", "rebel", "rebuild", "recall", "receive", "recipe", "record", "recycle",
    "reduce", "reflect", "reform", "refuse", "region", "regret", "regular", "reject", "relax", "release",
    "relief", "rely", "remain", "remember", "remind", "remove", "render", "renew", "rent", "reopen",
    "repair", "repeat", "replace", "report", "require", "rescue", "resemble", "resist", "resource", "response",
    "result", "retire", "retreat", "return", "reunion", "reveal", "review", "reward", "rhythm", "rib",
    "ribbon", "rice", "rich", "ride", "ridge", "rifle", "right", "rigid", "ring", "riot",
    "ripple", "risk", "ritual", "rival", "river", "road", "roast", "robot", "robust", "rocket",
    "romance", "roof", "rookie", "room", "rose", "rotate", "rough", "round", "route", "royal",
    "rubber", "rude", "rug", "rule", "run", "runway", "rural", "sad", "saddle", "sadness",
    "safe", "sail", "salad", "salmon", "salon", "salt", "salute", "same", "sample", "sand",
    "satisfy", "satoshi", "sauce", "sausage", "save", "say", "scale", "scan", "scare", "scatter",
    "scene", "scheme", "school", "science", "scissors", "scorpion", "scout", "scrap", "screen", "script",
    "scrub", "sea", "search", "season", "seat", "second", "secret", "section", "security", "seed",
    "seek", "segment", "select", "sell", "seminar", "senior", "sense", "sentence", "series", "service",
    "session", "settle", "setup", "seven", "shadow", "shaft", "shallow", "share", "shed", "shell",
    "sheriff", "shield", "shift", "shine", "ship", "shiver", "shock", "shoe", "shoot", "shop",
    "short", "shoulder", "shove", "shrimp", "shrug", "shuffle", "shy", "sibling", "sick", "side",
    "siege", "sight", "sign", "silent", "silk", "silly", "silver", "similar", "simple", "since",
    "sing", "siren", "sister", "situate", "six", "size", "skate", "sketch", "ski", "skill",
    "skin", "skirt", "skull", "slab", "slam", "sleep", "slender", "slice", "slide", "slight",
    "slim", "slogan", "slot", "slow", "slush", "small", "smart", "smile", "smoke", "smooth",
    "snack", "snake", "snap", "sniff", "snow", "soap", "soccer", "social", "sock", "soda",
    "soft", "solar", "soldier", "solid", "solution", "solve", "someone", "song", "soon", "sorry",
    "sort", "soul", "sound", "soup", "source", "south", "space", "spare", "spatial", "spawn",
    "speak", "special", "speed", "spell", "spend", "sphere", "spice", "spider", "spike", "spin",
    "spirit", "split", "spoil", "sponsor", "spoon", "sport", "spot", "spray", "spread", "spring",
    "spy", "square", "squeeze", "squirrel", "stable", "stadium", "staff", "stage", "stairs", "stamp",
    "stand", "start", "state", "stay", "steak", "steel", "stem", "step", "stereo", "stick",
    "still", "sting", "stock", "stomach", "stone", "stool", "story", "stove", "strategy", "street",
    "strike", "strong", "struggle", "student", "stuff", "stumble", "style", "subject", "submit", "subway",
    "success", "such", "sudden", "suffer", "sugar", "suggest", "suit", "summer", "sun", "sunny",
    "sunset", "super", "supply", "supreme", "sure", "surface", "surge", "surprise", "surround", "survey",
    "suspect", "sustain", "swallow", "swamp", "swap", "swarm", "swear", "sweet", "swift", "swim",
    "swing", "switch", "sword", "symbol", "symptom", "syrup", "system", "table", "tackle", "tag",
    "tail", "talent", "talk", "tank", "tape", "target", "task", "taste", "tattoo", "taxi",
    "teach", "team", "tell", "ten", "tenant", "tennis", "tent", "term", "test", "text",
    "thank", "that", "theme", "then", "theory", "there", "they", "thing", "this", "thought",
    "three", "thrive", "throw", "thumb", "thunder", "ticket", "tide", "tiger", "tilt", "timber",
    "time", "tiny", "tip", "tired", "tissue", "title", "toast", "tobacco", "today", "toddler",
    "toe", "together", "toilet", "token", "tomato", "tomorrow", "tone", "tongue", "tonight", "tool",
    "tooth", "top", "topic", "topple", "torch", "tornado", "tortoise", "toss", "total", "tourist",
    "toward", "tower", "town", "toy", "track", "trade", "traffic", "tragic", "train", "transfer",
    "trap", "trash", "travel", "tray", "treat", "tree", "trend", "trial", "tribe", "trick",
    "trigger", "trim", "trip", "trophy", "trouble", "truck", "true", "truly", "trumpet", "trust",
    "truth", "try", "tube", "tuition", "tumble", "tuna", "tunnel", "turkey", "turn", "turtle",
    "twelve", "twenty", "twice", "twin", "twist", "two", "type", "typical", "ugly", "umbrella",
    "unable", "unaware", "uncle", "uncover", "under", "undo", "unfair", "unfold", "unhappy", "uniform",
    "unique", "unit", "universe", "unknown", "unlock", "until", "unusual", "unveil", "update", "upgrade",
    "uphold", "upon", "upper", "upset", "urban", "urge", "usage", "use", "used", "useful",
    "useless", "usual", "utility", "vacant", "vacuum", "vague", "valid", "valley", "valve", "van",
    "vanish", "vapor", "various", "vast", "vault", "vehicle", "velvet", "vendor", "venture", "venue",
    "verb", "verify", "version", "very", "vessel", "veteran", "viable", "vibrant", "vicious", "victory",
    "video", "view", "village", "vintage", "violin", "virtual", "virus", "visa", "visit", "visual",
    "vital", "vivid", "vocal", "voice", "void", "volcano", "volume", "vote", "voyage", "wage",
    "wagon", "wait", "walk", "wall", "walnut", "want", "warfare", "warm", "warrior", "wash",
    "wasp", "waste", "water", "wave", "way", "wealth", "weapon", "wear", "weasel", "weather",
    "web", "wedding", "weekend", "weird", "welcome", "west", "wet", "whale", "what", "wheat",
    "wheel", "when", "where", "whip", "whisper", "wide", "width", "wife", "wild", "will",
    "win", "window", "wine", "wing", "wink", "winner", "winter", "wire", "wisdom", "wise",
    "wish", "witness", "wolf", "woman", "wonder", "wood", "wool", "word", "work", "world",
    "worry", "worth", "wrap", "wreck", "wrestle", "wrist", "write", "wrong", "yard", "year",
    "yellow", "you", "young", "youth", "zebra", "zero", "zone", "zoo",
})

# Common English stopwords that are NOT in BIP-39 (prevents prose false positives).
NON_BIP39_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "were", "been", "would", "could", "should",
    "your", "their", "which", "while", "some", "many", "much", "these", "those", "being",
    "doing", "having", "making", "where", "after", "through", "into", "over", "under", "does",
    "did", "has", "had", "was", "are", "not", "but", "our", "out", "its", "his", "her",
})

PLACEHOLDER_TOKENS = (
    "your_", "your-", "replace_me", "placeholder", "changeme", "example", "dummy",
    "sample", "xxxx", "000000", "11111111", "fake", "test_key", "test-key", "<api", "${",
)

KEYPAIR_ARRAY_RE = re.compile(r"\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*,?\s*\]", re.MULTILINE)
BASE58_SECRET_RE = re.compile(r"(?<![1-9A-HJ-NP-Za-km-z/._-])([1-9A-HJ-NP-Za-km-z]{87,88})(?![1-9A-HJ-NP-Za-km-z])")
RPC_URL_KEY_PATTERNS = (
    re.compile(r"(https?://[A-Za-z0-9.-]*helius-rpc\.com/?\?api-key=)([A-Za-z0-9_-]{16,64})", re.IGNORECASE),
    re.compile(r"(https?://[A-Za-z0-9.-]*quiknode\.pro/)([A-Za-z0-9]{24,64})/?", re.IGNORECASE),
    re.compile(r"(https?://[A-Za-z0-9.-]*alchemy\.com/v2/)([A-Za-z0-9_-]{20,64})", re.IGNORECASE),
    re.compile(r"(https?://[A-Za-z0-9.-]*rpcpool\.com/)([A-Za-z0-9_-]{20,64})", re.IGNORECASE),
)
ENV_RPC_KEY_RE = re.compile(
    r"((?:HELIUS|QUICKNODE|QUIKNODE|ALCHEMY|TRITON|SHYFT|SOLANA_RPC)_[A-Z0-9_]*(?:KEY|TOKEN|SECRET)\s*[:=]\s*['\"]?)"
    r"([A-Za-z0-9_-]{16,80})(['\"]?)",
    re.IGNORECASE,
)
MNEMONIC_CONTEXT_RE = re.compile(r"(?:mnemonic|seed[_\s-]?phrase|recovery[_\s-]?phrase|bip39|secret[_\s-]?phrase)", re.IGNORECASE)
WORD_SEQ_RE = re.compile(r"\b(?:[a-z]{3,8}\s+){11,23}[a-z]{3,8}\b")


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(tok in low for tok in PLACEHOLDER_TOKENS):
        return True
    if len(set(low)) <= 4:
        return True
    return False


def is_valid_solana_keypair_array(array_text: str) -> bool:
    nums = [int(n) for n in re.findall(r"\d+", array_text)]
    if len(nums) != 64:
        return False
    if any(n < 0 or n > 255 for n in nums):
        return False
    # Exclude trivial zero/constant/sequential test buffers
    if len(set(nums)) < 8:
        return False
    if nums == list(range(64)) or nums == list(range(1, 65)):
        return False
    return True


def is_likely_base58_secret(token: str, surrounding_line: str) -> bool:
    if len(token) not in (87, 88):
        return False
    if _is_placeholder(token):
        return False
    # High character diversity expected for a 64-byte Ed25519 keypair in base58
    if len(set(token)) < 18:
        return False
    low_line = surrounding_line.lower()
    # Exclude public explorer transaction URLs or explicitly labeled transaction signatures
    if "solscan.io/tx/" in low_line or "explorer.solana.com/tx/" in low_line or "solana.fm/tx/" in low_line:
        return False
    if re.search(r"\b(?:tx_?sig(?:nature)?|transaction_?sig(?:nature)?|signature)\b", low_line) and not re.search(
        r"\b(?:secret|private|keypair|wallet|signer|sk)\b", low_line
    ):
        return False
    return True


def find_mnemonic_matches(text: str) -> List[Tuple[int, int, int]]:
    """Return list of (start_idx, end_idx, word_count) for 12-word or 24-word BIP-39 mnemonics."""
    matches: List[Tuple[int, int, int]] = []
    # Scan token streams line by line to keep spans clean and deterministic
    offset = 0
    for line in text.splitlines(keepends=True):
        tokens = list(re.finditer(r"[a-zA-Z]{2,12}", line))
        n = len(tokens)
        has_ctx = bool(MNEMONIC_CONTEXT_RE.search(line))
        i = 0
        while i < n:
            matched_len = 0
            for target_len in (24, 12):
                if i + target_len > n:
                    continue
                window = tokens[i : i + target_len]
                # Ensure tokens are separated ONLY by whitespace (not punctuation/code operators)
                contiguous = True
                for j in range(target_len - 1):
                    sep = line[window[j].end() : window[j + 1].start()]
                    if not sep or not sep.isspace():
                        contiguous = False
                        break
                if not contiguous:
                    continue
                words = [m.group(0) for m in window]
                if not all(w.islower() and 3 <= len(w) <= 8 for w in words):
                    continue
                if any(w in NON_BIP39_STOPWORDS for w in words):
                    continue
                bip_hits = sum(1 for w in words if w in BIP39_WORDS)
                # Require high BIP-39 match ratio (all/nearly all words in BIP-39 wordlist)
                threshold = target_len if not has_ctx else max(target_len - 2, 10)
                if bip_hits >= threshold:
                    start = offset + window[0].start()
                    end = offset + window[-1].end()
                    matches.append((start, end, target_len))
                    matched_len = target_len
                    break
            i += matched_len if matched_len else 1
        offset += len(line)
    return matches


@dataclass(frozen=True)
class SecretHit:
    secret_type: str
    line: int
    placeholder: str
    start: int
    end: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "secret_type": self.secret_type,
            "line": self.line,
            "placeholder": self.placeholder,
        }


@dataclass
class RedactionResult:
    redacted_text: str
    findings: List[SecretHit] = field(default_factory=list)

    @property
    def redacted_count(self) -> int:
        return len(self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "redacted_count": self.redacted_count,
            "findings": [f.to_dict() for f in self.findings],
            "redacted_text": self.redacted_text,
        }


def _line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _line_at(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos)
    end = text.find("\n", pos)
    return text[0 if start == -1 else start + 1 : len(text) if end == -1 else end]


def detect_secrets(text: str) -> List[SecretHit]:
    """Deterministically detect Solana keypairs, base58 secrets, BIP-39 mnemonics, and RPC keys."""
    hits: List[SecretHit] = []

    # 1. 64-byte Solana keypair array
    for m in KEYPAIR_ARRAY_RE.finditer(text):
        if is_valid_solana_keypair_array(m.group(0)):
            hits.append(
                SecretHit(
                    secret_type="SOLANA_KEYPAIR_64B",
                    line=_line_number_at(text, m.start()),
                    placeholder="[REDACTED:SOLANA_KEYPAIR_64B]",
                    start=m.start(),
                    end=m.end(),
                )
            )

    # 2. RPC provider URL API keys
    for pat in RPC_URL_KEY_PATTERNS:
        for m in pat.finditer(text):
            secret_val = m.group(2)
            if not _is_placeholder(secret_val):
                hits.append(
                    SecretHit(
                        secret_type="SOLANA_RPC_API_KEY",
                        line=_line_number_at(text, m.start(2)),
                        placeholder="[REDACTED:SOLANA_RPC_API_KEY]",
                        start=m.start(2),
                        end=m.end(2),
                    )
                )

    # 3. .env / assignment RPC API keys
    for m in ENV_RPC_KEY_RE.finditer(text):
        secret_val = m.group(2)
        if not _is_placeholder(secret_val):
            hits.append(
                SecretHit(
                    secret_type="SOLANA_RPC_API_KEY",
                    line=_line_number_at(text, m.start(2)),
                    placeholder="[REDACTED:SOLANA_RPC_API_KEY]",
                    start=m.start(2),
                    end=m.end(2),
                )
            )

    # 4. 87-88 char base58 64-byte Solana secret keys
    for m in BASE58_SECRET_RE.finditer(text):
        token = m.group(1)
        line_str = _line_at(text, m.start(1))
        if is_likely_base58_secret(token, line_str):
            hits.append(
                SecretHit(
                    secret_type="SOLANA_BASE58_SECRET",
                    line=_line_number_at(text, m.start(1)),
                    placeholder="[REDACTED:SOLANA_BASE58_SECRET]",
                    start=m.start(1),
                    end=m.end(1),
                )
            )

    # 5. 12/24-word BIP-39 mnemonics
    for start, end, _wc in find_mnemonic_matches(text):
        hits.append(
            SecretHit(
                secret_type="BIP39_MNEMONIC",
                line=_line_number_at(text, start),
                placeholder="[REDACTED:BIP39_MNEMONIC]",
                start=start,
                end=end,
            )
        )

    # Deduplicate overlapping spans (keep earliest, longest)
    hits.sort(key=lambda h: (h.start, -(h.end - h.start)))
    non_overlapping: List[SecretHit] = []
    last_end = -1
    for h in hits:
        if h.start >= last_end:
            non_overlapping.append(h)
            last_end = h.end
    return non_overlapping


def redact_secrets(text: str) -> RedactionResult:
    """Deterministically redact all Solana secrets from text, JSON, or logs prior to LLM egress."""
    hits = detect_secrets(text)
    if not hits:
        return RedactionResult(redacted_text=text, findings=[])

    parts: List[str] = []
    cursor = 0
    for hit in hits:
        parts.append(text[cursor : hit.start])
        parts.append(hit.placeholder)
        cursor = hit.end
    parts.append(text[cursor:])
    return RedactionResult(redacted_text="".join(parts), findings=hits)


# ---------------------------------------------------------------------------
# Offline SPL / USDC Pre-Flight Transaction Policy Gate
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PolicyViolation:
    rule_id: str
    severity: str
    instruction_index: int
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "instruction_index": self.instruction_index,
            "message": self.message,
        }


@dataclass(frozen=True)
class PolicyDecision:
    decision: str  # "ALLOW" | "DENY"
    exit_code: int
    tx_version: str
    total_usdc: str
    projected_daily_usdc: str
    program_ids: List[str]
    violations: List[PolicyViolation]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision,
            "exit_code": self.exit_code,
            "tx_version": self.tx_version,
            "total_usdc": self.total_usdc,
            "projected_daily_usdc": self.projected_daily_usdc,
            "program_ids": self.program_ids,
            "violations": [v.to_dict() for v in self.violations],
        }


def _to_decimal(val: Any, default: Decimal = Decimal("0")) -> Decimal:
    if val is None:
        return default
    try:
        return Decimal(str(val))
    except (InvalidOperation, ValueError):
        return default


def _extract_instructions(tx_payload: Dict[str, Any]) -> Tuple[str, List[Dict[str, Any]]]:
    tx_version = str(tx_payload.get("version", "legacy"))
    if isinstance(tx_payload.get("instructions"), list):
        return tx_version, [ix for ix in tx_payload["instructions"] if isinstance(ix, dict)]
    msg = tx_payload.get("message")
    if isinstance(msg, dict) and isinstance(msg.get("instructions"), list):
        account_keys = msg.get("accountKeys") or msg.get("staticAccountKeys") or []
        resolved: List[Dict[str, Any]] = []
        for ix in msg["instructions"]:
            if not isinstance(ix, dict):
                continue
            item = dict(ix)
            if "programId" not in item and "program_id" not in item and isinstance(item.get("programIdIndex"), int):
                idx = item["programIdIndex"]
                if 0 <= idx < len(account_keys):
                    key_entry = account_keys[idx]
                    item["program_id"] = key_entry.get("pubkey", key_entry) if isinstance(key_entry, dict) else str(key_entry)
            resolved.append(item)
        return tx_version, resolved
    return tx_version, []


def _instruction_usdc_amount(ix: Dict[str, Any], usdc_mints: Sequence[str]) -> Decimal:
    mint = str(ix.get("mint") or ix.get("mint_address") or "")
    if "amount_usdc" in ix:
        return _to_decimal(ix["amount_usdc"])
    raw_amount = ix.get("amount")
    if raw_amount is None:
        return Decimal("0")
    decimals = int(ix.get("decimals", 6))
    # Count toward USDC spend if mint is in USDC mint list or asset is explicitly USDC
    asset = str(ix.get("asset", "")).upper()
    if mint in usdc_mints or asset == "USDC":
        return _to_decimal(raw_amount) / (Decimal(10) ** decimals)
    return Decimal("0")


def evaluate_tx_policy(
    tx_payload: Dict[str, Any],
    policy: Dict[str, Any],
    daily_spent_usdc: float = 0.0,
) -> PolicyDecision:
    """Validate a structured Solana v0/legacy transaction payload against a declarative JSON policy."""
    tx_version, instructions = _extract_instructions(tx_payload)
    violations: List[PolicyViolation] = []

    allowed_programs = set(policy.get("allowed_program_ids") or [])
    allowed_mints = set(policy.get("allowed_mint_addresses") or [])
    usdc_mints = set(policy.get("usdc_mint_addresses") or [MAINNET_USDC_MINT, DEVNET_USDC_MINT])
    if allowed_mints:
        usdc_mints = usdc_mints | {m for m in allowed_mints if m in (MAINNET_USDC_MINT, DEVNET_USDC_MINT)}

    max_usdc_per_tx = _to_decimal(policy.get("max_usdc_per_tx")) if policy.get("max_usdc_per_tx") is not None else None
    max_usdc_daily = _to_decimal(policy.get("max_usdc_daily")) if policy.get("max_usdc_daily") is not None else None
    max_sol_lamports = (
        int(policy["max_sol_lamports_per_tx"]) if policy.get("max_sol_lamports_per_tx") is not None else None
    )

    deny_set_authority = bool(policy.get("deny_set_authority", True))
    deny_approve = bool(policy.get("deny_approve", True))
    deny_permanent_delegate = bool(policy.get("deny_permanent_delegate", True))
    deny_close_account = bool(policy.get("deny_close_account", True))

    if not instructions:
        violations.append(
            PolicyViolation(
                rule_id="FW-000",
                severity="error",
                instruction_index=-1,
                message="Transaction payload contains zero instructions.",
            )
        )

    seen_programs: List[str] = []
    total_usdc = Decimal("0")
    total_lamports = 0

    for idx, ix in enumerate(instructions):
        program_id = str(ix.get("program_id") or ix.get("programId") or "").strip()
        ix_type = str(ix.get("type") or ix.get("instruction") or ix.get("action") or "").strip()
        ix_type_norm = ix_type.lower().replace("-", "_")

        if program_id and program_id not in seen_programs:
            seen_programs.append(program_id)

        # 1. Program ID allowlist check
        if not program_id:
            violations.append(
                PolicyViolation(
                    rule_id="FW-001",
                    severity="error",
                    instruction_index=idx,
                    message=f"Instruction #{idx} is missing a program_id.",
                )
            )
        elif allowed_programs and program_id not in allowed_programs:
            violations.append(
                PolicyViolation(
                    rule_id="FW-001",
                    severity="error",
                    instruction_index=idx,
                    message=f"Disallowed program_id '{program_id}' in instruction #{idx} ({ix_type or 'unknown'}).",
                )
            )

        # 2. Mint allowlist check (if instruction references a mint)
        mint = str(ix.get("mint") or ix.get("mint_address") or "").strip()
        if mint and allowed_mints and mint not in allowed_mints:
            violations.append(
                PolicyViolation(
                    rule_id="FW-002",
                    severity="error",
                    instruction_index=idx,
                    message=f"Disallowed mint address '{mint}' in instruction #{idx}.",
                )
            )

        # 3. Dangerous SPL / Token-2022 instruction blocks
        if deny_set_authority and ix_type_norm in ("set_authority", "setauthority"):
            violations.append(
                PolicyViolation(
                    rule_id="FW-003",
                    severity="error",
                    instruction_index=idx,
                    message=f"Blocked SPL SetAuthority instruction at index #{idx} (deny_set_authority=true).",
                )
            )

        if deny_approve and ix_type_norm in ("approve", "approve_checked", "approvechecked"):
            violations.append(
                PolicyViolation(
                    rule_id="FW-004",
                    severity="error",
                    instruction_index=idx,
                    message=f"Blocked SPL Approve/delegate instruction at index #{idx} (deny_approve=true).",
                )
            )

        if deny_close_account and ix_type_norm in ("close_account", "closeaccount"):
            violations.append(
                PolicyViolation(
                    rule_id="FW-005",
                    severity="error",
                    instruction_index=idx,
                    message=f"Blocked SPL CloseAccount instruction at index #{idx} (deny_close_account=true).",
                )
            )

        if deny_permanent_delegate:
            exts = [str(e).lower() for e in (ix.get("extensions") or ix.get("mint_extensions") or [])]
            has_perm_del = bool(ix.get("has_permanent_delegate")) or any(
                "permanentdelegate" in e.replace("_", "") for e in exts
            )
            if has_perm_del or ix_type_norm in ("initialize_permanent_delegate", "initializepermanentdelegate"):
                violations.append(
                    PolicyViolation(
                        rule_id="FW-006",
                        severity="error",
                        instruction_index=idx,
                        message=f"Blocked Token-2022 PermanentDelegate hazard at instruction #{idx}.",
                    )
                )

        # 4. Accumulate USDC & SOL transfer amounts
        if ix_type_norm in ("transfer", "transfer_checked", "transferchecked", "spl_transfer", "usdc_transfer"):
            if program_id == SYSTEM_PROGRAM_ID and "lamports" in ix:
                total_lamports += int(ix["lamports"])
            else:
                amt = _instruction_usdc_amount(ix, list(usdc_mints))
                if amt < 0:
                    violations.append(
                        PolicyViolation(
                            rule_id="FW-007",
                            severity="error",
                            instruction_index=idx,
                            message=f"Negative transfer amount in instruction #{idx}.",
                        )
                    )
                else:
                    total_usdc += amt
        elif program_id == SYSTEM_PROGRAM_ID and "lamports" in ix:
            total_lamports += int(ix["lamports"])

    # 5. Per-tx and daily spend cap checks
    if max_usdc_per_tx is not None and total_usdc > max_usdc_per_tx:
        violations.append(
            PolicyViolation(
                rule_id="FW-008",
                severity="error",
                instruction_index=-1,
                message=f"Transaction USDC amount {total_usdc:.6f} exceeds max_usdc_per_tx ({max_usdc_per_tx:.6f}).",
            )
        )

    projected_daily = _to_decimal(daily_spent_usdc) + total_usdc
    if max_usdc_daily is not None and projected_daily > max_usdc_daily:
        violations.append(
            PolicyViolation(
                rule_id="FW-009",
                severity="error",
                instruction_index=-1,
                message=(
                    f"Projected daily USDC spend {projected_daily:.6f} "
                    f"(spent={_to_decimal(daily_spent_usdc):.6f} + tx={total_usdc:.6f}) "
                    f"exceeds max_usdc_daily ({max_usdc_daily:.6f})."
                ),
            )
        )

    if max_sol_lamports is not None and total_lamports > max_sol_lamports:
        violations.append(
            PolicyViolation(
                rule_id="FW-010",
                severity="error",
                instruction_index=-1,
                message=f"Transaction lamports {total_lamports} exceeds max_sol_lamports_per_tx ({max_sol_lamports}).",
            )
        )

    decision = "DENY" if violations else "ALLOW"
    return PolicyDecision(
        decision=decision,
        exit_code=1 if violations else 0,
        tx_version=tx_version,
        total_usdc=f"{total_usdc:.6f}",
        projected_daily_usdc=f"{projected_daily:.6f}",
        program_ids=seen_programs,
        violations=violations,
    )


def load_json_file(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data
