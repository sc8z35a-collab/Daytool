class Ipv4SubnetInfo {
  const Ipv4SubnetInfo({
    required this.ip,
    required this.prefix,
    required this.mask,
    required this.wildcard,
    required this.network,
    required this.broadcast,
    required this.firstHost,
    required this.lastHost,
    required this.totalAddresses,
    required this.usableHosts,
    required this.ipBinary,
    required this.maskBinary,
    required this.networkClass,
    required this.scopeLabel,
    required this.ipv4MappedIpv6,
  });

  final String ip;
  final int prefix;
  final String mask;
  final String wildcard;
  final String network;
  final String broadcast;
  final String firstHost;
  final String lastHost;
  final int totalAddresses;
  final int usableHosts;
  final String ipBinary;
  final String maskBinary;
  final String networkClass;
  final String scopeLabel;
  final String ipv4MappedIpv6;
}

class SubnetSlice {
  const SubnetSlice({
    required this.cidr,
    required this.firstHost,
    required this.lastHost,
    required this.broadcast,
    required this.usableHosts,
  });

  final String cidr;
  final String firstHost;
  final String lastHost;
  final String broadcast;
  final int usableHosts;
}

class Ipv6Info {
  const Ipv6Info({
    required this.expanded,
    required this.compressed,
    required this.prefix,
    required this.networkExpanded,
    required this.scopeLabel,
  });

  final String expanded;
  final String compressed;
  final int prefix;
  final String networkExpanded;
  final String scopeLabel;
}

class SubnetEngine {
  const SubnetEngine._();

  static int? parseIpv4(String raw) {
    final parts = raw.trim().split('.');
    if (parts.length != 4) return null;
    var acc = 0;
    for (final p in parts) {
      final v = int.tryParse(p);
      if (v == null || v < 0 || v > 255) return null;
      acc = (acc << 8) | v;
    }
    return acc & 0xFFFFFFFF;
  }

  static String formatIpv4(int addr) {
    return '${(addr >> 24) & 0xFF}.${(addr >> 16) & 0xFF}.${(addr >> 8) & 0xFF}.${addr & 0xFF}';
  }

  static String formatBinaryIpv4(int addr) {
    return [
      ((addr >> 24) & 0xFF).toRadixString(2).padLeft(8, '0'),
      ((addr >> 16) & 0xFF).toRadixString(2).padLeft(8, '0'),
      ((addr >> 8) & 0xFF).toRadixString(2).padLeft(8, '0'),
      (addr & 0xFF).toRadixString(2).padLeft(8, '0'),
    ].join('.');
  }

  static int maskFromPrefix(int prefix) {
    if (prefix <= 0) return 0;
    if (prefix >= 32) return 0xFFFFFFFF;
    return (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF;
  }

  static int? prefixFromMask(String maskStr) {
    final m = parseIpv4(maskStr);
    if (m == null) return null;
    // Verify contiguous 1s followed by 0s
    final inv = (~m) & 0xFFFFFFFF;
    if ((inv & (inv + 1)) != 0) return null;
    var bits = 0;
    var cur = m;
    while (cur != 0) {
      bits += cur & 1;
      cur >>>= 1;
    }
    return bits;
  }

  static Ipv4SubnetInfo? analyzeIpv4(String input) {
    final trimmed = input.trim();
    if (trimmed.isEmpty) return null;
    String ipPart = trimmed;
    int prefix = 24;
    if (trimmed.contains('/')) {
      final pieces = trimmed.split('/');
      if (pieces.length != 2) return null;
      ipPart = pieces[0].trim();
      final pStr = pieces[1].trim();
      final parsedPrefix = int.tryParse(pStr) ?? prefixFromMask(pStr);
      if (parsedPrefix == null || parsedPrefix < 0 || parsedPrefix > 32) return null;
      prefix = parsedPrefix;
    }
    final ip = parseIpv4(ipPart);
    if (ip == null) return null;

    final mask = maskFromPrefix(prefix);
    final wildcard = (~mask) & 0xFFFFFFFF;
    final network = ip & mask;
    final broadcast = (network | wildcard) & 0xFFFFFFFF;
    final total = 1 << (32 - prefix);
    final int usable;
    final int firstHost;
    final int lastHost;
    if (prefix == 32) {
      usable = 1;
      firstHost = network;
      lastHost = network;
    } else if (prefix == 31) {
      // RFC 3021 point-to-point link
      usable = 2;
      firstHost = network;
      lastHost = broadcast;
    } else {
      usable = (total - 2).clamp(0, total);
      firstHost = (network + 1) & 0xFFFFFFFF;
      lastHost = (broadcast - 1) & 0xFFFFFFFF;
    }

    final firstOctet = (ip >> 24) & 0xFF;
    final secondOctet = (ip >> 16) & 0xFF;
    final netClass = switch (firstOctet) {
      < 128 => 'Class A',
      < 192 => 'Class B',
      < 224 => 'Class C',
      < 240 => 'Class D (Multicast)',
      _ => 'Class E (Reserved)',
    };

    String scope = 'Global / Public Unicast';
    if (firstOctet == 10 ||
        (firstOctet == 172 && secondOctet >= 16 && secondOctet <= 31) ||
        (firstOctet == 192 && secondOctet == 168)) {
      scope = 'RFC 1918 Private';
    } else if (firstOctet == 100 && secondOctet >= 64 && secondOctet <= 127) {
      scope = 'RFC 6598 CGNAT (Shared)';
    } else if (firstOctet == 127) {
      scope = 'Loopback';
    } else if (firstOctet == 169 && secondOctet == 254) {
      scope = 'Link-Local (APIPA)';
    } else if (firstOctet >= 224 && firstOctet <= 239) {
      scope = 'Multicast';
    }

    final hiHex = ((ip >> 16) & 0xFFFF).toRadixString(16).padLeft(4, '0');
    final loHex = (ip & 0xFFFF).toRadixString(16).padLeft(4, '0');

    return Ipv4SubnetInfo(
      ip: formatIpv4(ip),
      prefix: prefix,
      mask: formatIpv4(mask),
      wildcard: formatIpv4(wildcard),
      network: formatIpv4(network),
      broadcast: formatIpv4(broadcast),
      firstHost: formatIpv4(firstHost),
      lastHost: formatIpv4(lastHost),
      totalAddresses: total,
      usableHosts: usable,
      ipBinary: formatBinaryIpv4(ip),
      maskBinary: formatBinaryIpv4(mask),
      networkClass: netClass,
      scopeLabel: scope,
      ipv4MappedIpv6: '::ffff:$hiHex:$loHex',
    );
  }

  /// Splits an IPv4 CIDR block into sub-blocks of `targetPrefix` (up to 64 slices for UI safety).
  static List<SubnetSlice> splitSubnets(String cidr, int targetPrefix, {int maxSlices = 64}) {
    final info = analyzeIpv4(cidr);
    if (info == null || targetPrefix < info.prefix || targetPrefix > 32) return const [];
    final baseNet = parseIpv4(info.network)!;
    final count = 1 << (targetPrefix - info.prefix);
    final step = 1 << (32 - targetPrefix);
    final limit = count < maxSlices ? count : maxSlices;
    final slices = <SubnetSlice>[];
    for (var i = 0; i < limit; i++) {
      final net = (baseNet + i * step) & 0xFFFFFFFF;
      final sub = analyzeIpv4('${formatIpv4(net)}/$targetPrefix');
      if (sub != null) {
        slices.add(
          SubnetSlice(
            cidr: '${sub.network}/${sub.prefix}',
            firstHost: sub.firstHost,
            lastHost: sub.lastHost,
            broadcast: sub.broadcast,
            usableHosts: sub.usableHosts,
          ),
        );
      }
    }
    return slices;
  }

  static Ipv6Info? analyzeIpv6(String input) {
    final trimmed = input.trim();
    if (trimmed.isEmpty) return null;
    String addrPart = trimmed;
    int prefix = 64;
    if (trimmed.contains('/')) {
      final pieces = trimmed.split('/');
      if (pieces.length != 2) return null;
      addrPart = pieces[0].trim();
      final p = int.tryParse(pieces[1].trim());
      if (p == null || p < 0 || p > 128) return null;
      prefix = p;
    }

    final groups = _parseIpv6Groups(addrPart);
    if (groups == null) return null;

    final expanded = groups.map((g) => g.toRadixString(16).padLeft(4, '0')).join(':');
    final compressed = _compressIpv6(groups);

    // Mask to prefix
    final netGroups = List<int>.filled(8, 0);
    for (var i = 0; i < 8; i++) {
      final bitStart = i * 16;
      if (prefix >= bitStart + 16) {
        netGroups[i] = groups[i];
      } else if (prefix > bitStart) {
        final keep = prefix - bitStart;
        final mask = (0xFFFF << (16 - keep)) & 0xFFFF;
        netGroups[i] = groups[i] & mask;
      }
    }
    final netExpanded = netGroups.map((g) => g.toRadixString(16).padLeft(4, '0')).join(':');

    String scope = 'Global Unicast';
    if (groups.every((g) => g == 0)) {
      scope = 'Unspecified (::)';
    } else if (groups.sublist(0, 7).every((g) => g == 0) && groups[7] == 1) {
      scope = 'Loopback (::1)';
    } else if ((groups[0] & 0xFFC0) == 0xFE80) {
      scope = 'Link-Local (fe80::/10)';
    } else if ((groups[0] & 0xFE00) == 0xFC00) {
      scope = 'Unique Local (fc00::/7)';
    } else if ((groups[0] & 0xFF00) == 0xFF00) {
      scope = 'Multicast (ff00::/8)';
    }

    return Ipv6Info(
      expanded: expanded,
      compressed: compressed,
      prefix: prefix,
      networkExpanded: netExpanded,
      scopeLabel: scope,
    );
  }

  static List<int>? _parseIpv6Groups(String raw) {
    final halves = raw.split('::');
    if (halves.length > 2) return null;
    List<int>? parseSide(String side) {
      if (side.isEmpty) return <int>[];
      final parts = side.split(':');
      final out = <int>[];
      for (final p in parts) {
        if (p.isEmpty || p.length > 4) return null;
        final v = int.tryParse(p, radix: 16);
        if (v == null || v < 0 || v > 0xFFFF) return null;
        out.add(v);
      }
      return out;
    }

    if (halves.length == 1) {
      final all = parseSide(halves[0]);
      if (all == null || all.length != 8) return null;
      return all;
    }
    final left = parseSide(halves[0]);
    final right = parseSide(halves[1]);
    if (left == null || right == null) return null;
    final missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    return [...left, ...List<int>.filled(missing, 0), ...right];
  }

  static String _compressIpv6(List<int> groups) {
    var bestStart = -1;
    var bestLen = 0;
    var curStart = -1;
    var curLen = 0;
    for (var i = 0; i < 8; i++) {
      if (groups[i] == 0) {
        if (curStart == -1) curStart = i;
        curLen++;
        if (curLen > bestLen) {
          bestStart = curStart;
          bestLen = curLen;
        }
      } else {
        curStart = -1;
        curLen = 0;
      }
    }
    if (bestLen < 2) {
      return groups.map((g) => g.toRadixString(16)).join(':');
    }
    final left = groups.sublist(0, bestStart).map((g) => g.toRadixString(16)).join(':');
    final right = groups.sublist(bestStart + bestLen).map((g) => g.toRadixString(16)).join(':');
    return '$left::$right';
  }
}
