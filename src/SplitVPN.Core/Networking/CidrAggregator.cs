using System.Net;
using System.Net.Sockets;

namespace SplitVPN.Core.Networking;

public readonly record struct IpInterval(ulong Start, ulong End) : IComparable<IpInterval>
{
    public int CompareTo(IpInterval other)
    {
        var c = Start.CompareTo(other.Start);
        return c != 0 ? c : End.CompareTo(other.End);
    }
}

public readonly record struct CidrBlock(uint Network, byte PrefixLength)
{
    public IPAddress NetworkIp => CidrAggregator.ToIpAddress(Network);
    public uint Mask => PrefixLength == 0 ? 0u : unchecked(0xFFFFFFFFu << (32 - PrefixLength));
    public IPAddress MaskIp => CidrAggregator.ToIpAddress(Mask);

    public bool Contains(uint ipHostOrder) => (ipHostOrder & Mask) == Network;

    public override string ToString() => $"{NetworkIp}/{PrefixLength}";
}

public sealed class IpIntervalSet
{
    private readonly IpInterval[] _merged;

    public IpIntervalSet(List<IpInterval> mergedIntervals)
    {
        _merged = mergedIntervals.ToArray();
    }

    public int IntervalCount => _merged.Length;

    public bool Contains(uint ipHostOrder)
    {
        int lo = 0;
        int hi = _merged.Length - 1;
        ulong target = ipHostOrder;
        while (lo <= hi)
        {
            int mid = lo + ((hi - lo) >> 1);
            var iv = _merged[mid];
            if (target < iv.Start)
            {
                hi = mid - 1;
            }
            else if (target > iv.End)
            {
                lo = mid + 1;
            }
            else
            {
                return true;
            }
        }
        return false;
    }

    public bool Contains(IPAddress ip)
    {
        return CidrAggregator.TryToHostOrderUInt32(ip, out var val) && Contains(val);
    }
}

public static class CidrAggregator
{
    public static bool TryToHostOrderUInt32(IPAddress ip, out uint result)
    {
        result = 0;
        if (ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }
        Span<byte> b = stackalloc byte[4];
        if (!ip.TryWriteBytes(b, out _))
        {
            return false;
        }
        result = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        return true;
    }

    public static IPAddress ToIpAddress(uint ipHostOrder)
    {
        Span<byte> b =
        [
            (byte)((ipHostOrder >> 24) & 0xFF),
            (byte)((ipHostOrder >> 16) & 0xFF),
            (byte)((ipHostOrder >> 8) & 0xFF),
            (byte)(ipHostOrder & 0xFF)
        ];
        return new IPAddress(b);
    }

    public static bool IsPrivateOrReserved(ulong ipHostOrder)
    {
        // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4+
        return (ipHostOrder >= 0x0A000000UL && ipHostOrder <= 0x0AFFFFFFUL) ||
               (ipHostOrder >= 0xAC100000UL && ipHostOrder <= 0xAC1FFFFFUL) ||
               (ipHostOrder >= 0xC0A80000UL && ipHostOrder <= 0xC0A8FFFFUL) ||
               (ipHostOrder >= 0x7F000000UL && ipHostOrder <= 0x7FFFFFFFUL) ||
               (ipHostOrder >= 0xA9FE0000UL && ipHostOrder <= 0xA9FEFFFFUL) ||
               ipHostOrder >= 0xE0000000UL;
    }

    public static bool TryParseCidr(string? text, bool allowPrivate, out IpInterval interval)
    {
        interval = default;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var trimmed = text.Trim();
        var ipPart = trimmed;
        int prefix = 32;

        int slash = trimmed.IndexOf('/');
        if (slash >= 0)
        {
            ipPart = trimmed[..slash].Trim();
            if (!int.TryParse(trimmed[(slash + 1)..].Trim(), out prefix))
            {
                return false;
            }
        }

        // Reject /0 and /1 to avoid colliding with redirect-gateway def1 (0.0.0.0/1, 128.0.0.0/1)
        if (prefix < 2 || prefix > 32)
        {
            return false;
        }

        if (!IPAddress.TryParse(ipPart, out var ip) || !TryToHostOrderUInt32(ip, out var addr))
        {
            return false;
        }

        ulong mask = (0xFFFFFFFFUL << (32 - prefix)) & 0xFFFFFFFFUL;
        ulong start = addr & mask;
        ulong end = start | (~mask & 0xFFFFFFFFUL);

        if (!allowPrivate && (IsPrivateOrReserved(start) || IsPrivateOrReserved(end)))
        {
            return false;
        }

        interval = new IpInterval(start, end);
        return true;
    }

    public static List<IpInterval> Merge(List<IpInterval> raw)
    {
        var result = new List<IpInterval>();
        if (raw is null || raw.Count == 0)
        {
            return result;
        }

        raw.Sort();
        ulong curStart = raw[0].Start;
        ulong curEnd = raw[0].End;

        for (int i = 1; i < raw.Count; i++)
        {
            var next = raw[i];
            if (next.Start <= curEnd + 1)
            {
                if (next.End > curEnd)
                {
                    curEnd = next.End;
                }
            }
            else
            {
                result.Add(new IpInterval(curStart, curEnd));
                curStart = next.Start;
                curEnd = next.End;
            }
        }

        result.Add(new IpInterval(curStart, curEnd));
        return result;
    }

    public static List<IpInterval> Subtract(List<IpInterval> baseMerged, List<IpInterval> subMerged)
    {
        if (subMerged is null || subMerged.Count == 0 || baseMerged.Count == 0)
        {
            return baseMerged;
        }

        var result = new List<IpInterval>();
        int j = 0;

        foreach (var b in baseMerged)
        {
            ulong cur = b.Start;
            while (j < subMerged.Count && subMerged[j].End < cur)
            {
                j++;
            }

            int k = j;
            while (k < subMerged.Count && subMerged[k].Start <= b.End)
            {
                if (subMerged[k].Start > cur)
                {
                    result.Add(new IpInterval(cur, subMerged[k].Start - 1));
                }

                if (subMerged[k].End >= b.End)
                {
                    cur = b.End + 1;
                    break;
                }

                cur = subMerged[k].End + 1;
                k++;
            }

            if (cur <= b.End)
            {
                result.Add(new IpInterval(cur, b.End));
            }
        }

        return result;
    }

    public static List<CidrBlock> ToCidrs(List<IpInterval> merged)
    {
        var blocks = new List<CidrBlock>(merged.Count);
        foreach (var iv in merged)
        {
            ulong cur = iv.Start;
            while (cur <= iv.End)
            {
                ulong remaining = iv.End - cur + 1;
                int hostBits = 0;
                while (hostBits < 30)
                {
                    ulong nextSize = 1UL << (hostBits + 1);
                    if (nextSize > remaining)
                    {
                        break;
                    }
                    if ((cur & (nextSize - 1)) != 0)
                    {
                        break;
                    }
                    hostBits++;
                }

                byte prefix = (byte)(32 - hostBits);
                blocks.Add(new CidrBlock((uint)cur, prefix));
                cur += 1UL << hostBits;
            }
        }
        return blocks;
    }
}
