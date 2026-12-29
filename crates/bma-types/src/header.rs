/// A header's name as the loosest server reads it: lower case, and every character that is no
/// letter or digit a `-`. CGI, WSGI and PHP servers hand a program `x_forwarded_for` and
/// `x-forwarded-for` as one name. Two names are one when they read the same.
#[must_use]
pub fn name_as_read(name: &str) -> String {
    let read = |c: char| if c.is_ascii_alphanumeric() { c } else { '-' };
    name.to_ascii_lowercase().chars().map(read).collect()
}
