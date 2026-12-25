//! `--token-guide` (feature F10, chunk C2): a fixed note that tells a model how to read
//! the tokens in a stripped copy. Plain ASCII, at most 40 lines of at most 100
//! characters, holding no real value and nothing a detector would replace (F10.2,
//! F10.3). It is the same in every build of a version (F10.4).

pub const TEXT: &str = "\
How to read a copy made by PII Scrubber

Real values in this text were replaced with tokens before it was shared with you.
Each token stands for one real value that you cannot see.

Forms you will meet
  <PREFIX_n>        a plain token, such as <IP_3> or <EMAIL_12>
  <LABEL.PREFIX_n>  a value that belongs to a named thing, such as <DEV0001.HOST_2>
                    (DEV is a device, USR a person, SITE a site, SVC a service)
  <IP_NET3_7>       an address in network 3; tokens with the same NET number share
                    a network (IP_NET for IPv4, IPV6_NET for IPv6)
  <MCAST_2>         a multicast address (MCAST6 for IPv6); IP_LL is link-local
  <MACMC_1>         a group (multicast) hardware address
  {PREFIX_n}        the same tokens inside file and folder names, written with braces

What the tokens tell you
- The same token always means the same real value, in every file of this copy.
- Different tokens mean different real values.
- The prefix says what kind of value it was: IP, IPV6, MAC, EMAIL, HOST, URL, and so on.
- Dates and times are real and were not changed, so you can line events up by time.
- A file named _WITHHELD.txt at the top of the copy lists files that are missing
  from it, with the reason each one was left out.

Rules for your answer
- Do not try to guess, work out or reconstruct the real values behind the tokens.
- Keep every token exactly as written, brackets included, wherever you mention it.
  The person who shared this copy can put the real values back only if the tokens
  are unchanged.
- Refer to a thing by its token, for example: the device <DEV0001.HOST_2> lost
  contact with <IP_3> at 10:15.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_and_within_the_limits() {
        assert!(TEXT.is_ascii());
        assert!(TEXT.lines().count() <= 40);
        assert!(TEXT.lines().all(|l| l.len() <= 100));
        for word in [
            "<PREFIX_n>",
            "<LABEL.PREFIX_n>",
            "{PREFIX_n}",
            "_WITHHELD.txt",
            "IP_NET",
        ] {
            assert!(TEXT.contains(word), "{word}");
        }
    }
}
