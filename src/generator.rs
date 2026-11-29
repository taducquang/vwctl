//! Cryptographically secure password and passphrase generator.

use crate::error::{Result, VwError};
use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use serde::Deserialize;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SPECIAL: &str = "!@#$%^&*";
const AMBIGUOUS: &str = "Il1O0o";

#[derive(Debug, Clone, Deserialize)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub special: bool,
    pub avoid_ambiguous: bool,
    pub min_digits: usize,
    pub min_special: usize,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            special: true,
            avoid_ambiguous: false,
            min_digits: 1,
            min_special: 1,
        }
    }
}

/// Generate a random password.
pub fn generate_password(opts: &PasswordOptions) -> Result<String> {
    if opts.length < 4 || opts.length > 1024 {
        return Err(VwError::invalid("password length must be between 4 and 1024"));
    }
    let filter = |s: &str| -> Vec<char> {
        s.chars()
            .filter(|c| !(opts.avoid_ambiguous && AMBIGUOUS.contains(*c)))
            .collect()
    };
    let mut sets: Vec<(Vec<char>, usize)> = Vec::new();
    if opts.lowercase {
        sets.push((filter(LOWER), 1));
    }
    if opts.uppercase {
        sets.push((filter(UPPER), 1));
    }
    if opts.digits {
        sets.push((filter(DIGITS), opts.min_digits.max(1)));
    }
    if opts.special {
        sets.push((filter(SPECIAL), opts.min_special.max(1)));
    }
    if sets.is_empty() {
        return Err(VwError::invalid("at least one character class must be enabled"));
    }
    let required: usize = sets.iter().map(|(_, n)| *n).sum();
    if required > opts.length {
        return Err(VwError::invalid(
            "password length is too short for the requested minimum counts",
        ));
    }
    let mut rng = OsRng;
    let mut chars: Vec<char> = Vec::with_capacity(opts.length);
    for (set, min) in &sets {
        for _ in 0..*min {
            chars.push(set[rng.gen_range(0..set.len())]);
        }
    }
    let all: Vec<char> = sets.iter().flat_map(|(s, _)| s.iter().copied()).collect();
    while chars.len() < opts.length {
        chars.push(all[rng.gen_range(0..all.len())]);
    }
    chars.shuffle(&mut rng);
    Ok(chars.into_iter().collect())
}

#[derive(Debug, Clone, Deserialize)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 5,
            separator: "-".into(),
            capitalize: false,
            include_number: false,
        }
    }
}

/// Generate a random passphrase from the built-in English word list.
pub fn generate_passphrase(opts: &PassphraseOptions) -> Result<String> {
    if opts.words < 3 || opts.words > 20 {
        return Err(VwError::invalid("passphrase word count must be between 3 and 20"));
    }
    let mut rng = OsRng;
    let mut words: Vec<String> = (0..opts.words)
        .map(|_| {
            let w = WORDS[rng.gen_range(0..WORDS.len())];
            if opts.capitalize {
                let mut c = w.chars();
                match c.next() {
                    Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                    None => String::new(),
                }
            } else {
                w.to_string()
            }
        })
        .collect();
    if opts.include_number {
        let idx = rng.gen_range(0..words.len());
        words[idx].push_str(&rng.gen_range(0..10).to_string());
    }
    Ok(words.join(&opts.separator))
}

/// Number of words in the built-in list.
pub fn wordlist_len() -> usize {
    WORDS.len()
}

static WORDS: &[&str] = &[
    "able", "acid", "acorn", "actor", "adapt", "agent", "agile", "alarm", "album", "alder",
    "alley", "almond", "alpine", "amber", "anchor", "angle", "ankle", "apple", "april", "apron",
    "arch", "arena", "armor", "arrow", "aspen", "atlas", "attic", "august", "autumn", "avenue",
    "badge", "bagel", "baker", "ballet", "bamboo", "banjo", "barley", "basil", "basket", "beacon",
    "beard", "beaver", "bench", "berry", "bicycle", "birch", "biscuit", "blanket", "blossom", "bonus",
    "border", "bottle", "boulder", "bounce", "branch", "bread", "breeze", "bridge", "bright", "bronze",
    "bubble", "bucket", "buffalo", "butter", "button", "cabin", "cactus", "camel", "camera", "candle",
    "canyon", "carbon", "carpet", "castle", "cedar", "cellar", "cereal", "chalk", "cherry", "chess",
    "chimney", "cider", "cinema", "circle", "citrus", "clever", "cliff", "clock", "cloud", "clover",
    "cobalt", "coconut", "coffee", "comet", "copper", "coral", "cotton", "cougar", "cradle", "crater",
    "crayon", "crimson", "crystal", "cushion", "daisy", "dancer", "dawn", "delta", "desert", "diamond",
    "dinner", "dolphin", "domino", "dragon", "drift", "drum", "eagle", "earth", "echo", "eclipse",
    "elbow", "elder", "ember", "emerald", "engine", "equal", "evening", "fabric", "falcon", "feather",
    "fiddle", "field", "finch", "flame", "flannel", "flint", "flower", "forest", "fossil", "fountain",
    "fox", "frost", "galaxy", "garden", "garlic", "gentle", "ginger", "glacier", "glider", "globe",
    "goblet", "golden", "gravel", "grove", "guitar", "hammer", "harbor", "harvest", "hazel", "helmet",
    "heron", "hickory", "hill", "honey", "horizon", "hunter", "igloo", "island", "ivory", "jacket",
    "jaguar", "jasmine", "jelly", "jungle", "juniper", "kettle", "kitten", "ladder", "lagoon", "lantern",
    "laurel", "lemon", "lentil", "lilac", "linen", "lizard", "lotus", "lumber", "magnet", "mango",
    "maple", "marble", "meadow", "melody", "mirror", "mitten", "monkey", "moose", "mosaic", "mountain",
    "muffin", "mustard", "napkin", "nectar", "needle", "nickel", "noodle", "nutmeg", "oasis", "ocean",
    "olive", "onion", "opal", "orange", "orbit", "orchid", "otter", "oyster", "paddle", "palace",
    "panda", "pantry", "paper", "parrot", "peanut", "pebble", "pencil", "pepper", "piano", "picnic",
    "pillow", "pine", "planet", "pocket", "pollen", "pond", "poplar", "potato", "prairie", "pumpkin",
    "puzzle", "quartz", "quill", "rabbit", "radish", "rainbow", "raven", "ribbon", "river", "rocket",
    "saddle", "saffron", "salmon", "sapphire", "scarlet", "season", "shadow", "shell", "silver", "sketch",
    "spider", "spruce", "squirrel", "stable", "summit", "sunset", "swallow", "table", "teapot", "thistle",
    "thunder", "tiger", "timber", "tomato", "torch", "tulip", "tunnel", "turtle", "umbrella", "valley",
    "velvet", "violet", "walnut", "wander", "willow", "window", "winter", "wizard", "yellow", "zephyr",
];
