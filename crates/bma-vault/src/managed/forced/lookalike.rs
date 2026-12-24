//! Letters a person reads as another one: drawn letters a label may not have, and letters read as
//! the one they look like. `vectors/credential-forms/forced-secret.json` states the tables for
//! the app.

use unicode_normalization::UnicodeNormalization;

use super::{is_letter, is_mark};

/// Latin letters that are no letter of the English alphabet by NFKD, by the one they are read
/// as: with a stroke, a hook or a tail, the insular ones, `ɑ`, `ɡ`, `ı`, `ĸ`, `ß`.
pub const LATIN_LOOKALIKES: [(&str, &str); 53] = [
    ("A", "ȺⱭ"),
    ("a", "ɑᶏᶐⱥ"),
    ("B", "ƁƂƄɃꞖ"),
    ("b", "ƀƃƅɓᵬᶀꞗ"),
    ("C", "ƇȻʗꞒꟄ"),
    ("c", "ƈȼɕꞓꞔ𝼝"),
    ("D", "ÐĐƉƊƋꝹꟇ"),
    ("d", "ðđƌȡɖɗᵭᶁᶑꝺꟈ𝼥"),
    ("E", "ƐɆ"),
    ("e", "ɇɛᶒᶓ℮ⱸꬴ"),
    ("F", "ƑꝻꞘ"),
    ("f", "ƒᵮᶂꝼꞙ"),
    ("G", "ƓǤꝽꞠꞬ"),
    ("g", "ǥɠɡᵹᶃꞡ"),
    ("H", "ĦⱧꞪ"),
    ("h", "ħɦⱨꞕ"),
    ("I", "ƖƗ"),
    ("i", "ıɨɩᵼᶖ𝼚"),
    ("J", "ɈꞲ"),
    ("j", "ȷɉɟʄʝ"),
    ("K", "ƘⱩꝀꝂꝄꞢ"),
    ("k", "ĸƙᶄⱪꝁꝃꝅꞣ"),
    ("L", "ŁȽⱠⱢꝆꝈꞭ"),
    ("l", "łƚǀȴɫɬɭᶅⱡꝇꝉꞎꬷꬸꬹ𝼑𝼓𝼦"),
    ("M", "Ɱ"),
    ("m", "ɱᵯᶆꬺ"),
    ("N", "ŊƝȠꞐꞤ"),
    ("n", "ŋƞȵɲɳᵰᶇꞑꞥꬻ𝼧"),
    ("O", "ØƟꝊꝌꟀ"),
    ("o", "øɵⱺꝋꝍꟁ𝼛"),
    ("P", "ÞƤǷⱣꝐꝒꝔꝤꝦ"),
    ("p", "þƥƿᵱᵽᶈꝑꝓꝕꝥꝧ"),
    ("Q", "ꝖꝘ"),
    ("q", "ɋʠꝗꝙ"),
    ("R", "ƦɌⱤꝚꞂꞦ"),
    ("r", "ɍɼɽɾᵲᵳᶉꝛꞃꞧꭉ𝼖𝼨"),
    ("S", "ƧⱾꞄꞨꟅꟉꟌ"),
    ("s", "ƨȿʂᵴᶊẜẝꞅꞩꟊꟍ𝼞𝼩"),
    ("SS", "ẞ"),
    ("ss", "ß"),
    ("T", "ŦƬƮȾꞆ"),
    ("t", "ŧƫƭȶʈᵵⱦꞇ𝼉𝼪"),
    ("U", "ƱɄꞸ"),
    ("u", "ʉʊᵿᶙꞹꭎꭒ"),
    ("V", "ƲỼꝞ"),
    ("v", "ʋᶌỽⱱⱴꝟ"),
    ("W", "Ⱳ"),
    ("w", "ⱳ"),
    ("x", "ᶍꭖꭗꭘꭙ"),
    ("Y", "ƔƳɎỾ"),
    ("y", "ƴɏɣỿꭚ"),
    ("Z", "ƵȤⱫⱿꝢꟆ"),
    ("z", "ƶȥɀʐʑᵶᶎⱬꝣ"),
];

/// Cyrillic and Greek letters by the Latin one they look like. Read so only in a word made of
/// nothing else: `КЕУ` is, `Ключ` is not.
pub const OTHER_LOOKALIKES: [(&str, &str); 42] = [
    ("A", "АΑ"),
    ("a", "аα"),
    ("B", "ВΒ"),
    ("C", "С"),
    ("c", "с"),
    ("d", "ԁ"),
    ("E", "ЕΕ"),
    ("e", "еε"),
    ("g", "ԍ"),
    ("H", "НΗ"),
    ("h", "һ"),
    ("I", "ІΙӀ"),
    ("i", "іι"),
    ("J", "ЈͿ"),
    ("j", "јϳ"),
    ("K", "КΚ"),
    ("k", "кκ"),
    ("l", "ӏ"),
    ("M", "МΜ"),
    ("m", "м"),
    ("N", "Ν"),
    ("n", "η"),
    ("O", "ОΟ"),
    ("o", "оσο"),
    ("P", "РΡ"),
    ("p", "рρ"),
    ("Q", "Ԛ"),
    ("q", "ԛ"),
    ("S", "Ѕ"),
    ("s", "ѕ"),
    ("T", "ТΤ"),
    ("t", "тτ"),
    ("u", "υ"),
    ("V", "Ѵ"),
    ("v", "ѵν"),
    ("W", "Ԝ"),
    ("w", "ԝω"),
    ("X", "ХΧ"),
    ("x", "хχ"),
    ("Y", "УҮΥ"),
    ("y", "уүγ"),
    ("Z", "Ζ"),
];

/// The small capitals: letters of a phonetic alphabet that show a word in capitals.
pub const SMALL_CAPITALS: &str = "\
    ɢɪɴɶʀʁʏʙʛʜʟᴀᴁᴃᴄᴅᴆᴇᴊᴋᴌᴍᴎᴏᴐᴕᴘᴙᴚᴛᴜᴠᴡᴢᴣᴦᴧᴨᴩᴪᴫᵻᵾⱻꜰꜱꝶꞮꞯꟺꭆꭥ𐞀𝼂𝼄𝼐";

/// The enclosed letters, flags included: parenthesized and circled, then squared, negative and
/// regional.
pub const ENCLOSED_LETTERS: [(char, char); 2] =
    [('\u{249c}', '\u{24e9}'), ('\u{1f110}', '\u{1f1ff}')];

/// An enclosed letter or a small capital: shown as a letter, and no letter of a word.
pub(super) fn has_drawn_letter(text: &str) -> bool {
    let enclosed = |c: char| ENCLOSED_LETTERS.iter().any(|(a, z)| (*a..=*z).contains(&c));
    text.chars().any(enclosed) || text.nfkd().any(|c| SMALL_CAPITALS.contains(c))
}

fn read_as(table: &[(&'static str, &str)], c: char) -> Option<&'static str> {
    let row = table.iter().find(|(_, looks)| looks.contains(c));
    row.map(|(letter, _)| *letter)
}

/// NFKD without marks: `ñ` is `n`, a full-width letter the letter, `ﬁ` two letters.
pub(super) fn unmarked(text: &str) -> impl Iterator<Item = char> {
    text.nfkd().filter(|c| !is_mark(*c))
}

/// `text` without marks, each lookalike as the letter it is read as.
pub(super) fn folded(text: &str) -> Vec<char> {
    let mut latin = Vec::with_capacity(text.len());
    for c in unmarked(text) {
        match read_as(&LATIN_LOOKALIKES, c) {
            Some(letters) => latin.extend(letters.chars()),
            None => latin.push(c),
        }
    }
    let mut read = Vec::with_capacity(latin.len());
    for run in latin.chunk_by(|a, b| is_letter(*a) == is_letter(*b)) {
        let other: Option<String> = run.iter().map(|c| read_as(&OTHER_LOOKALIKES, *c)).collect();
        match other {
            Some(word) => read.extend(word.chars()),
            None => read.extend_from_slice(run),
        }
    }
    read
}
