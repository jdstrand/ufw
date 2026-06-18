"""backend_nftables.py: nftables backend for ufw"""

#
# This file is part of ufw, the nftables backend.
#
# Copyright 2026 Canonical Ltd.
#
# SPDX-License-Identifier: GPL-3.0-only
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3,
# as published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

import os
import re
import shutil
import stat
import sys
import tempfile
import time

from ufw.common import UFWError, UFWRule
import ufw.backend
import ufw.common
import ufw.util


# satisy flake8: our setup of gettext in src/ufw makes the assignment of '_'
# show up as undefined under flake8. Add a noop conditional to assign it to
# something reasonable under flake8 checks. Thanks Dan Ryan.
if False:
    _ = str

# nftables table and family used by ufw
NFT_TABLE = "ufw"
NFT_FAMILY = "inet"

# Rate limit applied to log statements for log levels below 'full'. Mirrors the
# iptables backend's '-m limit --limit 3/min --limit-burst 10'.
NFT_LOG_RATE_LIMIT = "limit rate 3/minute burst 10 packets"

# NFLOG group used when LOGGING_BACKEND is 'netfilter'. nftables 'log group 0'
# is the default NFLOG group and matches the iptables backend, which uses
# NFLOG without an explicit group.
NFT_LOG_NFLOG_GROUP = 0


def format_log_stmt(prefix, backend="kernel", syslog_level=""):
    """Return an nftables 'log' statement honouring the configured backend.

    - kernel:   'log prefix "<prefix>" [level <syslog_level>]' (kernel ring
                buffer, the equivalent of the iptables LOG target)
    - netfilter:'log prefix "<prefix>" group <N>' (NFLOG target)

    The returned string does not include a trailing verdict; callers append
    'accept'/'drop'/'reject' as needed.
    """
    if backend == "netfilter":
        return 'log prefix "%s" group %d' % (prefix, NFT_LOG_NFLOG_GROUP)

    # kernel (default)
    stmt = 'log prefix "%s"' % prefix
    if syslog_level != "":
        stmt += " level %s" % syslog_level
    return stmt


def format_rule_nft(rule, log_backend="kernel", syslog_level=""):
    """Translate a UFWRule into an nftables add rule expression string.

    Returns a string suitable for use as the body of:
        add rule inet ufw <chain> <returned-string>
    """
    parts = []

    # Address-family qualifier when we need to distinguish v4 vs v6 addresses
    # (inet family handles both, but address matchers are family-specific)
    if rule.v6:
        af = "ip6"
    else:
        af = "ip"

    # Interfaces
    if rule.interface_in != "":
        parts.append('iifname "%s"' % rule.interface_in)
    if rule.interface_out != "":
        parts.append('oifname "%s"' % rule.interface_out)

    # Protocol
    proto = rule.protocol
    if proto != "any":
        parts.append("meta l4proto %s" % proto)

    # Source and destination addresses (skip wildcard defaults)
    if rule.src not in ("0.0.0.0/0", "::/0"):
        parts.append("%s saddr %s" % (af, rule.src))
    if rule.dst not in ("0.0.0.0/0", "::/0"):
        parts.append("%s daddr %s" % (af, rule.dst))

    # Ports (only meaningful when protocol is tcp or udp)
    if proto in ("tcp", "udp"):
        if rule.multi:
            # multiport: comma-separated list
            if rule.dport != "any":
                ports = rule.dport.replace(",", ", ")
                parts.append("%s dport { %s }" % (proto, ports))
            if rule.sport != "any":
                ports = rule.sport.replace(",", ", ")
                parts.append("%s sport { %s }" % (proto, ports))
        else:
            if rule.dport != "any":
                parts.append("%s dport %s" % (proto, rule.dport))
            if rule.sport != "any":
                parts.append("%s sport %s" % (proto, rule.sport))

    # Application comment (carried as nftables comment metadata)
    if rule.dapp != "" or rule.sapp != "":
        pat_space = re.compile(" ")
        comment_parts = []
        if rule.dapp != "":
            comment_parts.append("dapp_" + pat_space.sub("%20", rule.dapp))
        if rule.sapp != "":
            comment_parts.append("sapp_" + pat_space.sub("%20", rule.sapp))
        parts.append('comment "%s"' % ",".join(comment_parts))

    # Log prefix for logging actions
    log_prefix = ""
    if rule.logtype != "":
        if rule.action == "allow":
            log_prefix = "[UFW ALLOW] "
        elif rule.action == "limit":
            log_prefix = "[UFW LIMIT] "
        else:
            log_prefix = "[UFW BLOCK] "

    # Action / verdict
    if rule.action == "allow":
        if log_prefix:
            parts.append(format_log_stmt(log_prefix, log_backend, syslog_level))
        parts.append("accept")
    elif rule.action == "reject":
        if log_prefix:
            parts.append(format_log_stmt(log_prefix, log_backend, syslog_level))
        if proto == "tcp":
            parts.append("reject with tcp reset")
        else:
            parts.append("reject")
    elif rule.action == "limit":
        # Rate limiting: use nftables meter to track per-source-IP connection rate
        meter_name = "ufw-user-limit-%s" % ("v6" if rule.v6 else "v4")
        parts.append(
            "ct state new meter %s { %s saddr limit rate 6/minute } " % (meter_name, af)
        )
        if log_prefix:
            parts.append(format_log_stmt(log_prefix, log_backend, syslog_level))
        parts.append("drop")
    else:  # deny / drop
        if log_prefix:
            parts.append(format_log_stmt(log_prefix, log_backend, syslog_level))
        parts.append("drop")

    return " ".join(parts)


class UFWBackendNftables(ufw.backend.UFWBackend):
    """nftables backend for ufw"""

    def __init__(self, dryrun, rootdir=None, datadir=None):
        """UFWBackendNftables initialization"""
        self.comment_str = "# " + ufw.common.programName + "_comment #"
        self.rootdir = rootdir
        self.datadir = datadir

        files = {}
        config_dir = ufw.util._findpath(ufw.common.config_dir, datadir)

        files["rules"] = os.path.join(config_dir, "ufw/user.nft")
        files["before_rules"] = os.path.join(config_dir, "ufw/before.nft")
        files["after_rules"] = os.path.join(config_dir, "ufw/after.nft")
        files["init"] = os.path.join(
            ufw.util._findpath(ufw.common.state_dir, rootdir), "ufw-init"
        )

        ufw.backend.UFWBackend.__init__(
            self, "nftables", dryrun, files, rootdir=rootdir, datadir=datadir
        )

        self.nft = os.path.join(ufw.common.nftables_dir, "nft")

        # nftables supports limit natively; set cap to True unconditionally
        self.caps = {"limit": {"4": True, "6": True}}

    def initcaps(self):
        """Initialize capabilities. nftables supports all features natively."""
        pass

    # ------------------------------------------------------------------
    # Rule I/O
    # ------------------------------------------------------------------

    def _read_rules(self):
        """Read in rules that were added by ufw.

        The ### tuple ### comment format is backend-neutral and is reused
        verbatim from the iptables backend.
        """
        rfns = [self.files["rules"]]

        for f in rfns:
            try:
                orig = ufw.util.open_file_read(f)
            except Exception:
                err_msg = _("Couldn't open '%s' for reading") % (f)
                raise UFWError(err_msg)

            pat_tuple = re.compile(r"^### tuple ###\s*")
            pat_iface_in = re.compile(r"in_\w+")
            pat_iface_out = re.compile(r"out_\w+")
            for orig_line in orig:
                line = orig_line

                comment = ""
                if " comment=" in orig_line:
                    line, hex = orig_line.split(r" comment=")
                    comment = hex.strip()

                if pat_tuple.match(line):
                    tupl = pat_tuple.sub("", line)
                    tmp = re.split(r"\s+", tupl.strip())
                    if len(tmp) < 6 or len(tmp) > 9:
                        wmsg = _("Skipping malformed tuple (bad length): %s") % (tupl)
                        ufw.util.warn(wmsg)
                        continue

                    dtype = "in"
                    interface_in = ""
                    interface_out = ""
                    if len(tmp) == 7 or len(tmp) == 9:
                        wmsg = _("Skipping malformed tuple (iface): %s") % (tupl)
                        dtype = tmp[-1].split("_")[0]
                        if "_" in tmp[-1]:
                            if (
                                "!" in tmp[-1]
                                and pat_iface_in.search(tmp[-1])
                                and pat_iface_out.search(tmp[-1])
                            ):
                                interface_in = tmp[-1].split("!")[0].partition("_")[2]
                                interface_out = tmp[-1].split("!")[1].partition("_")[2]
                            elif tmp[-1].startswith("in_"):
                                interface_in = tmp[-1].partition("_")[2]
                            elif tmp[-1].startswith("out_"):
                                interface_out = tmp[-1].partition("_")[2]
                            else:
                                ufw.util.warn(wmsg)
                                continue

                    try:
                        action = tmp[0]
                        forward = False
                        if ":" in action:
                            forward = True
                            action = action.split(":")[1]
                        if len(tmp) < 8:
                            rule = UFWRule(
                                action,
                                tmp[1],
                                tmp[2],
                                tmp[3],
                                tmp[4],
                                tmp[5],
                                dtype,
                                forward,
                                comment,
                            )
                        else:
                            rule = UFWRule(
                                action,
                                tmp[1],
                                tmp[2],
                                tmp[3],
                                tmp[4],
                                tmp[5],
                                dtype,
                                forward,
                                comment,
                            )
                            pat_space = re.compile("%20")
                            if tmp[6] != "-":
                                rule.dapp = pat_space.sub(" ", tmp[6])
                            if tmp[7] != "-":
                                rule.sapp = pat_space.sub(" ", tmp[7])
                        if interface_in != "":
                            rule.set_interface("in", interface_in)
                        if interface_out != "":
                            rule.set_interface("out", interface_out)

                    except UFWError:
                        warn_msg = _("Skipping malformed tuple: %s") % (tupl)
                        ufw.util.warn(warn_msg)
                        continue

                    # nftables backend uses a single unified rule file;
                    # distinguish v4/v6 by address content
                    if tmp[3].startswith(":") or tmp[5].startswith(":"):
                        rule.set_v6(True)
                        self.rules6.append(rule)
                    else:
                        rule.set_v6(False)
                        self.rules.append(rule)

            orig.close()

    def _write_rules(self, v6=False):
        """Write out rules to the user.nft file.

        Both v4 and v6 rules are written to the same file since nftables
        inet family handles both address families in a single table.
        When v6=False we write all rules (both v4 and v6) to keep the
        single-file model consistent; when v6=True we skip (already done).
        """
        if v6:
            # All rules written in the v4 pass; nothing to do for v6
            return

        rules_file = self.files["rules"]

        if not os.access(rules_file, os.W_OK):
            err_msg = _("'%s' is not writable" % (rules_file))
            raise UFWError(err_msg)

        try:
            fns = ufw.util.open_files(rules_file)
        except Exception:
            raise

        if self.dryrun:
            fd = sys.stdout.fileno()
        else:
            fd = fns["tmp"]

        ufw.util.write_to_file(fd, "# ufw-nftables user rules\n")
        ufw.util.write_to_file(fd, "# This file is managed by ufw\n\n")
        ufw.util.write_to_file(fd, "### RULES ###\n\n")

        for r in self.rules + self.rules6:
            action = r.action
            if r.forward:
                action = "route:" + r.action
            if r.logtype != "":
                action += "_" + r.logtype

            ifaces = ""
            if r.interface_in == "" and r.interface_out == "":
                ifaces = r.direction
            elif r.interface_in != "" and r.interface_out != "":
                ifaces = "in_%s!out_%s" % (r.interface_in, r.interface_out)
            else:
                if r.interface_in != "":
                    ifaces += "%s_%s" % (r.direction, r.interface_in)
                else:
                    ifaces += "%s_%s" % (r.direction, r.interface_out)

            if r.dapp == "" and r.sapp == "":
                tstr = "### tuple ### %s %s %s %s %s %s %s" % (
                    action,
                    r.protocol,
                    r.dport,
                    r.dst,
                    r.sport,
                    r.src,
                    ifaces,
                )
                if r.comment != "":
                    tstr += " comment=%s" % r.comment
                ufw.util.write_to_file(fd, tstr + "\n")
            else:
                pat_space = re.compile(" ")
                dapp = "-"
                if r.dapp:
                    dapp = pat_space.sub("%20", r.dapp)
                sapp = "-"
                if r.sapp:
                    sapp = pat_space.sub("%20", r.sapp)
                tstr = "### tuple ### %s %s %s %s %s %s %s %s %s" % (
                    action,
                    r.protocol,
                    r.dport,
                    r.dst,
                    r.sport,
                    r.src,
                    dapp,
                    sapp,
                    ifaces,
                )
                if r.comment != "":
                    tstr += " comment=%s" % r.comment
                ufw.util.write_to_file(fd, tstr + "\n")

            # Determine the target chain
            chain_suffix = "input"
            if r.forward:
                chain_suffix = "forward"
            elif r.direction == "out":
                chain_suffix = "output"
            chain = "ufw-user-%s" % chain_suffix

            log_backend, syslog_level = self._logging_backend_info()
            rule_expr = format_rule_nft(r, log_backend, syslog_level)
            ufw.util.write_to_file(
                fd,
                "add rule %s %s %s %s\n\n" % (NFT_FAMILY, NFT_TABLE, chain, rule_expr),
            )

        ufw.util.write_to_file(fd, "### END RULES ###\n")

        try:
            if self.dryrun:
                ufw.util.close_files(fns, False)
            else:
                ufw.util.close_files(fns)
        except Exception:
            raise

    # ------------------------------------------------------------------
    # Firewall lifecycle
    # ------------------------------------------------------------------

    def _need_reload(self, v6):
        """Check whether the ufw-user-input chain exists in the running ruleset."""
        if self.dryrun:
            return False

        (rc, out) = ufw.util.cmd(
            [self.nft, "list", "chain", NFT_FAMILY, NFT_TABLE, "ufw-user-input"]
        )
        if rc != 0:
            ufw.util.debug("_need_reload: forcing reload")
            return True
        return False

    def _reload_user_rules(self):
        """Flush and reload the ufw-user-* chains from user.nft."""
        err_msg = _("problem running")
        if self.dryrun:
            ufw.util.msg("> | nft -f user.nft")
            return

        if not self.is_enabled():
            return

        # Flush user chains before reloading
        for chain in ["ufw-user-input", "ufw-user-output", "ufw-user-forward"]:
            (rc, out) = ufw.util.cmd(
                [self.nft, "flush", "chain", NFT_FAMILY, NFT_TABLE, chain]
            )
            if rc != 0:
                raise UFWError(err_msg + " nft flush chain %s" % chain)

        (rc, out) = ufw.util.cmd([self.nft, "-f", self.files["rules"]])
        if rc != 0:
            raise UFWError(err_msg + " nft: %s" % out)

    def get_running_raw(self, rules_type):
        """Show current running nftables state."""
        if self.dryrun:
            out = "> " + _("Checking nftables\n")
            return out

        if rules_type in ("before", "user", "after"):
            chains = {
                "before": [
                    "ufw-before-input",
                    "ufw-before-output",
                    "ufw-before-forward",
                ],
                "user": ["ufw-user-input", "ufw-user-output", "ufw-user-forward"],
                "after": ["ufw-after-input", "ufw-after-output", "ufw-after-forward"],
            }
            out = ""
            for chain in chains[rules_type]:
                (rc, tmp) = ufw.util.cmd(
                    [self.nft, "list", "chain", NFT_FAMILY, NFT_TABLE, chain]
                )
                out += tmp
                if rc != 0:
                    raise UFWError(out)
            return out
        elif rules_type in ("builtins", "logging"):
            # nftables logging is inline (log statements within the ufw chains)
            # rather than in dedicated logging chains, so the full table is the
            # most complete view available for both of these.
            (rc, out) = ufw.util.cmd([self.nft, "list", "table", NFT_FAMILY, NFT_TABLE])
        else:  # "raw" and any unknown type
            (rc, out) = ufw.util.cmd([self.nft, "list", "ruleset"])

        if rc != 0:
            raise UFWError(out)
        return out

    def set_default_policy(self, policy, direction):
        """Sets default policy of the firewall."""
        if not self.dryrun:
            if policy not in ("allow", "deny", "reject"):
                err_msg = _("Unsupported policy '%s'") % (policy)
                raise UFWError(err_msg)

            if direction not in ("incoming", "outgoing", "routed"):
                err_msg = _("Unsupported policy for direction '%s'") % (direction)
                raise UFWError(err_msg)

            chain_map = {
                "incoming": "input",
                "outgoing": "output",
                "routed": "forward",
            }
            nft_action = {"allow": "accept", "deny": "drop", "reject": "reject"}[policy]
            chain = "ufw-%s" % chain_map[direction]

            (rc, out) = ufw.util.cmd(
                [
                    self.nft,
                    "add",
                    "chain",
                    NFT_FAMILY,
                    NFT_TABLE,
                    chain,
                    "{ policy %s ; }" % nft_action,
                ]
            )
            if rc != 0:
                raise UFWError(_("Could not set default policy: %s") % out)

            # Persist in the defaults file
            ipt_chain = chain_map[direction].upper()
            try:
                self.set_default(
                    self.files["defaults"],
                    "DEFAULT_%s_POLICY" % ipt_chain,
                    '"%s"' % policy.upper(),
                )
            except Exception:
                raise

        rstr = _("Default %(direction)s policy changed to '%(policy)s'\n") % (
            {"direction": direction, "policy": policy}
        )
        rstr += _("(be sure to update your rules accordingly)")
        return rstr

    def set_rule(self, rule, allow_reload=True):
        """Update firewall with the given rule."""
        rstr = ""

        if rule.v6 and not self.use_ipv6():
            err_msg = _("Adding IPv6 rule failed: IPv6 not enabled")
            raise UFWError(err_msg)

        if rule.multi and rule.protocol not in ("udp", "tcp"):
            err_msg = _("Must specify 'tcp' or 'udp' with multiple ports")
            raise UFWError(err_msg)

        newrules = []
        found = False
        modified = False

        rules = self.rules
        position = rule.position
        if rule.v6:
            rules = self.rules6

        if position < 0 or position > len(rules):
            err_msg = _("Invalid position '%d'") % (position)
            raise UFWError(err_msg)

        if position > 0 and rule.remove:
            err_msg = _("Cannot specify insert and delete")
            raise UFWError(err_msg)

        try:
            rule.normalize()
        except Exception:
            raise

        count = 1
        inserted = False
        matches = 0
        last = ("", "", "", "")
        for r in rules:
            try:
                r.normalize()
            except Exception:
                raise

            current = (r.dst, r.src, r.dapp, r.sapp)
            if count == position:
                if (
                    (last[2] == "" and last[3] == "" and count > 1)
                    or (current[2] == "" and current[3] == "")
                    or last != current
                ):
                    inserted = True
                    newrules.append(rule.dup_rule())
                    last = ("", "", "", "")
                else:
                    position += 1
            last = current
            count += 1

            ret = UFWRule.match(r, rule)
            if ret < 1:
                matches += 1

            if ret == 0 and not found and not inserted:
                found = True
                if not rule.remove:
                    newrules.append(rule.dup_rule())
            elif ret == -2 and rule.remove and rule.comment == "":
                found = True
            elif ret < 0 and not rule.remove and not inserted:
                found = True
                modified = True
                newrules.append(rule.dup_rule())
            else:
                newrules.append(r)

        if inserted:
            if matches > 0:
                rstr = _("Skipping inserting existing rule")
                if rule.v6:
                    rstr += " (v6)"
                return rstr
        else:
            if not found and not rule.remove:
                newrules.append(rule.dup_rule())

            if not found and rule.remove and not self.dryrun:
                rstr = _("Could not delete non-existent rule")
                if rule.v6:
                    rstr += " (v6)"
                return rstr
            elif found and not rule.remove and not modified:
                rstr = _("Skipping adding existing rule")
                if rule.v6:
                    rstr += " (v6)"
                return rstr

        if rule.v6:
            self.rules6 = newrules
        else:
            self.rules = newrules

        try:
            self._write_rules(False)  # writes all rules (v4+v6) in one pass
        except UFWError:
            raise
        except Exception:
            err_msg = _("Couldn't update rules file")
            UFWError(err_msg)

        rstr = _("Rules updated")
        if rule.v6:
            rstr = _("Rules updated (v6)")

        if self.is_enabled() and not self.dryrun:
            if modified or self._need_reload(rule.v6) or inserted:
                rstr = ""
                if inserted:
                    rstr += _("Rule inserted")
                else:
                    rstr += _("Rule updated")
                if rule.v6:
                    rstr += " (v6)"
                if allow_reload:
                    try:
                        self._reload_user_rules()
                    except Exception:
                        raise
                else:
                    rstr += _(" (skipped reloading firewall)")
            elif found and rule.remove:
                rstr = _("Rule deleted")
                if rule.v6:
                    rstr += " (v6)"
                if allow_reload:
                    try:
                        self._reload_user_rules()
                    except Exception:
                        raise
                else:
                    rstr += _(" (skipped reloading firewall)")
            elif not found and not modified and not rule.remove:
                rstr = _("Rule added")
                if rule.v6:
                    rstr += " (v6)"

        return rstr

    def stop_firewall(self):
        """Stop the firewall by removing the ufw table."""
        if self.dryrun:
            ufw.util.msg("> " + _("running ufw-init"))
            return

        args = [self.files["init"]]
        if self.rootdir is not None and self.datadir is not None:
            args += ["--rootdir", self.rootdir, "--datadir", self.datadir]
        args.append("force-stop")
        (rc, out) = ufw.util.cmd(args)
        if rc != 0:
            err_msg = _("problem running ufw-init\n%s" % out)
            raise UFWError(err_msg)

    def start_firewall(self):
        """Start the firewall."""
        if self.dryrun:
            ufw.util.msg("> " + _("running ufw-init"))
            return

        args = [self.files["init"]]
        if self.rootdir is not None and self.datadir is not None:
            args += ["--rootdir", self.rootdir, "--datadir", self.datadir]
        args.append("start")
        (rc, out) = ufw.util.cmd(args)
        if rc != 0:
            err_msg = _("problem running ufw-init\n%s" % out)
            raise UFWError(err_msg)

        if "loglevel" not in self.defaults or self.defaults["loglevel"] not in list(
            self.loglevels.keys()
        ):
            try:
                self.set_loglevel("low")
            except Exception:
                err_msg = _("Could not set LOGLEVEL")
                raise UFWError(err_msg)
        else:
            try:
                self.update_logging(self.defaults["loglevel"])
            except Exception:
                err_msg = _("Could not load logging rules")
                raise UFWError(err_msg)

    def _logging_backend_info(self):
        """Return (backend, syslog_level) for nft log statements.

        Reads LOGGING_BACKEND ('kernel' or 'netfilter') and, for the kernel
        backend, KERNEL_SYSLOG_LEVEL from the parsed defaults.
        """
        backend = self.defaults.get("logging_backend", "kernel")
        syslog_level = ""
        if backend == "kernel":
            syslog_level = self.defaults.get("kernel_syslog_level", "")
        return (backend, syslog_level)

    def _get_logging_rules(self, level):
        """Return the per-level logging statements for the ufw-owned chains.

        nftables logging is inline: each returned tuple is
        (chain, statement) where 'statement' is a complete nft rule body
        (log + optional rate limit + verdict) to be added to 'chain'.

        Logging of packets that did not match any rule is placed in the
        ufw-track-* chains, which ufw fully owns and rebuilds on every level
        change (so no rule-handle bookkeeping is needed). This keeps logging
        purely inline without dedicated *-logging-* helper chains.
        """
        rules_t = []

        if level not in self.loglevels:
            err_msg = _("Invalid log level '%s'") % (level)
            raise UFWError(err_msg)

        if level == "off":
            return rules_t

        backend, syslog_level = self._logging_backend_info()

        def logstmt(prefix):
            return format_log_stmt(prefix, backend, syslog_level)

        # Rate limit for everything below 'full'
        rate = ""
        if self.loglevels[level] < self.loglevels["full"]:
            rate = NFT_LOG_RATE_LIMIT + " "

        directions = {
            "input": "ufw-track-input",
            "output": "ufw-track-output",
            "forward": "ufw-track-forward",
        }

        for d, chain in directions.items():
            policy = self._get_default_policy(d)

            # 'high' and 'full' audit every packet reaching the track chain.
            # 'medium' audits only new connections. Emit the audit log first so
            # it fires regardless of the policy verdict that follows.
            if self.loglevels[level] >= self.loglevels["high"]:
                rules_t.append((chain, "%s%s" % (rate, logstmt("[UFW AUDIT] "))))
            elif self.loglevels[level] >= self.loglevels["medium"]:
                rules_t.append(
                    (chain, "ct state new %s%s" % (rate, logstmt("[UFW AUDIT] ")))
                )

            # Default-policy logging: anything reaching the track chain did not
            # match a defined rule. low+ logs blocked packets; medium+ also logs
            # allowed packets.
            if policy in ("deny", "reject"):
                rules_t.append((chain, "%s%s" % (rate, logstmt("[UFW BLOCK] "))))
            elif self.loglevels[level] >= self.loglevels["medium"]:
                rules_t.append((chain, "%s%s" % (rate, logstmt("[UFW ALLOW] "))))

            # Preserve tracking behaviour: accept new connections when the
            # policy is accept (mirrors the conntrack accept set up at start).
            if policy == "allow":
                rules_t.append((chain, "ct state new accept"))

        return rules_t

    def update_logging(self, level):
        """Update the log level: rebuild ufw-owned logging and reload rules."""
        if level not in list(self.loglevels.keys()):
            err_msg = _("Invalid log level '%s'") % (level)
            raise UFWError(err_msg)

        rules_t = self._get_logging_rules(level)

        if self.dryrun:
            for chain, stmt in rules_t:
                ufw.util.msg(
                    "> add rule %s %s %s %s" % (NFT_FAMILY, NFT_TABLE, chain, stmt)
                )
            return

        # Update the user rules file (per-rule logging may have changed)
        try:
            self._write_rules(False)
        except UFWError:
            raise
        except Exception:
            err_msg = _("Couldn't update rules file for logging")
            UFWError(err_msg)

        if not self.is_enabled():
            return

        # Rebuild the ufw-owned track chains with the level's logging, then
        # reload the user rules. The chain rebuild is written to a temporary
        # file and applied with a single 'nft -f' so the change is atomic.
        script = ""
        for chain in ("ufw-track-input", "ufw-track-output", "ufw-track-forward"):
            script += "flush chain %s %s %s\n" % (NFT_FAMILY, NFT_TABLE, chain)
        for chain, stmt in rules_t:
            script += "add rule %s %s %s %s\n" % (NFT_FAMILY, NFT_TABLE, chain, stmt)

        (fd, tmpname) = tempfile.mkstemp(prefix="ufw-nft-log-")
        try:
            os.write(fd, script.encode("utf-8"))
            os.close(fd)
            (rc, out) = ufw.util.cmd([self.nft, "-f", tmpname])
        finally:
            try:
                os.unlink(tmpname)
            except OSError:
                pass
        if rc != 0:
            raise UFWError(_("Could not update logging: %s") % out)

        try:
            self._reload_user_rules()
        except Exception:
            raise

    def get_app_rules_from_system(self, template, v6):
        """Return a list of UFWRules from the current ruleset matching template."""
        rules = self.rules6 if v6 else self.rules
        app_rules = []

        norm = template.dup_rule()
        norm.set_v6(v6)
        norm.normalize()
        tupl = norm.get_app_tuple()

        for r in rules:
            tmp = r.dup_rule()
            tmp.normalize()
            if tmp.get_app_tuple() == tupl:
                app_rules.append(tmp)

        return app_rules

    def reset(self):
        """Reset the firewall"""
        res = ""

        if self.dryrun:
            ufw.util.msg("> " + _("resetting nftables"))
            return res

        # Remove the running ruleset by deleting the ufw table. Ignore errors
        # since the table may not exist (firewall already stopped).
        (rc, out) = ufw.util.cmd([self.nft, "delete", "table", NFT_FAMILY, NFT_TABLE])
        if rc != 0:
            ufw.util.debug("reset: table may not exist: %s" % out)

        # Restore the on-disk rule files to their installed defaults, backing
        # up the current ones first (mirrors the iptables backend behaviour).
        share_dir = ufw.util._findpath(ufw.common.share_dir, self.rootdir)

        # First make sure we have all the original files
        allfiles = []
        for i in self.files:
            if not self.files[i].endswith(".nft"):
                continue
            allfiles.append(self.files[i])
            fn = os.path.join(share_dir, "nftables", os.path.basename(self.files[i]))
            if not os.path.isfile(fn):
                err_msg = _("Could not find '%s'. Aborting") % (fn)
                raise UFWError(err_msg)

        ext = time.strftime("%Y%m%d_%H%M%S")

        # This implementation will intentionally traceback if someone tries to
        # do something to take advantage of the race conditions here.

        # Don't do anything if the files already exist
        for i in allfiles:
            fn = "%s.%s" % (i, ext)
            if os.path.exists(fn):
                err_msg = _("'%s' already exists. Aborting") % (fn)
                raise UFWError(err_msg)

        # Move the old to the new
        for i in allfiles:
            fn = "%s.%s" % (i, ext)
            res += _("Backing up '%(old)s' to '%(new)s'\n") % (
                {"old": os.path.basename(i), "new": fn}
            )
            os.rename(i, fn)

        # Copy files into place
        for i in allfiles:
            old = "%s.%s" % (i, ext)
            shutil.copy(
                os.path.join(share_dir, "nftables", os.path.basename(i)),
                os.path.dirname(i),
            )
            shutil.copymode(old, i)

            try:
                statinfo = os.stat(i)
                mode = statinfo[stat.ST_MODE]
            except Exception:
                warn_msg = _("Couldn't stat '%s'") % (i)
                ufw.util.warn(warn_msg)
                continue

            if mode & stat.S_IWOTH:
                res += _("WARN: '%s' is world writable") % (i)
            elif mode & stat.S_IROTH:
                res += _("WARN: '%s' is world readable") % (i)

        return res
