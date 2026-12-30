using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace SplitVPN.Core.Networking;

public static class DnsPacketCodec
{
    public const ushort TypeA = 1;
    public const ushort TypeAAAA = 28;

    public static byte[] BuildAQuery(string domain, ushort transactionId = 0x1234)
    {
        var normalized = domain.Trim().TrimEnd('.');
        var labels = normalized.Split('.', StringSplitOptions.RemoveEmptyEntries);
        int qnameLength = labels.Sum(l => 1 + l.Length) + 1;
        var packet = new byte[12 + qnameLength + 4];

        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(0, 2), transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), 0x0100); // RD=1
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 1);      // QDCOUNT=1

        int offset = 12;
        foreach (var label in labels)
        {
            var ascii = Encoding.ASCII.GetBytes(label);
            packet[offset++] = (byte)ascii.Length;
            ascii.CopyTo(packet.AsSpan(offset, ascii.Length));
            offset += ascii.Length;
        }
        packet[offset++] = 0; // Root terminator

        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset, 2), TypeA);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset + 2, 2), 1); // IN
        return packet;
    }

    public static bool TryParseQuery(ReadOnlySpan<byte> packet, out ushort transactionId, out string qname, out ushort qtype)
    {
        transactionId = 0;
        qname = string.Empty;
        qtype = 0;

        if (packet.Length < 12)
        {
            return false;
        }

        transactionId = BinaryPrimitives.ReadUInt16BigEndian(packet[0..2]);
        ushort qdcount = BinaryPrimitives.ReadUInt16BigEndian(packet[4..6]);
        if (qdcount == 0)
        {
            return false;
        }

        int offset = 12;
        if (!TryReadName(packet, ref offset, out qname))
        {
            return false;
        }

        if (offset + 4 > packet.Length)
        {
            return false;
        }

        qtype = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
        return true;
    }

    public static List<IPAddress> ExtractIpv4Answers(ReadOnlySpan<byte> response)
    {
        var result = new List<IPAddress>();
        if (response.Length < 12)
        {
            return result;
        }

        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(response[2..4]);
        bool isResponse = (flags & 0x8000) != 0;
        int rcode = flags & 0x000F;
        if (!isResponse || rcode != 0)
        {
            return result;
        }

        ushort qdcount = BinaryPrimitives.ReadUInt16BigEndian(response[4..6]);
        ushort ancount = BinaryPrimitives.ReadUInt16BigEndian(response[6..8]);
        if (ancount == 0)
        {
            return result;
        }

        int offset = 12;
        for (int i = 0; i < qdcount; i++)
        {
            if (!TrySkipName(response, ref offset) || offset + 4 > response.Length)
            {
                return result;
            }
            offset += 4; // QTYPE + QCLASS
        }

        for (int i = 0; i < ancount; i++)
        {
            if (!TrySkipName(response, ref offset) || offset + 10 > response.Length)
            {
                return result;
            }

            ushort type = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(offset, 2));
            ushort cls = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(offset + 2, 2));
            ushort rdlength = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdlength > response.Length)
            {
                return result;
            }

            if (type == TypeA && cls == 1 && rdlength == 4)
            {
                result.Add(new IPAddress(response.Slice(offset, 4)));
            }

            offset += rdlength;
        }

        return result;
    }

    public static byte[] BuildEmptyNoErrorResponse(ReadOnlySpan<byte> query)
    {
        // Copy header + question section, set QR=1, RA=1, RCODE=0, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
        int offset = 12;
        if (query.Length < 12 || !TrySkipName(query, ref offset) || offset + 4 > query.Length)
        {
            return [];
        }

        int questionEnd = offset + 4;
        var resp = new byte[questionEnd];
        query[..questionEnd].CopyTo(resp);

        ushort reqFlags = BinaryPrimitives.ReadUInt16BigEndian(query[2..4]);
        // Preserve RD bit (0x0100), set QR (0x8000) and RA (0x0080)
        ushort respFlags = (ushort)(0x8080 | (reqFlags & 0x0100));
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), respFlags);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), 1); // QDCOUNT
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(6, 2), 0); // ANCOUNT
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(8, 2), 0); // NSCOUNT
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(10, 2), 0); // ARCOUNT
        return resp;
    }

    public static bool TrySkipName(ReadOnlySpan<byte> packet, ref int offset)
    {
        int jumps = 0;
        while (offset < packet.Length)
        {
            byte len = packet[offset];
            if (len == 0)
            {
                offset++;
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (offset + 1 >= packet.Length)
                {
                    return false;
                }
                offset += 2;
                return true;
            }

            if ((len & 0xC0) != 0)
            {
                return false;
            }

            offset += 1 + len;
            if (++jumps > 128)
            {
                return false;
            }
        }
        return false;
    }

    public static bool TryReadName(ReadOnlySpan<byte> packet, ref int offset, out string name)
    {
        var sb = new StringBuilder();
        int cur = offset;
        bool jumped = false;
        int endOffset = offset;
        int jumps = 0;

        while (cur < packet.Length)
        {
            byte len = packet[cur];
            if (len == 0)
            {
                if (!jumped)
                {
                    endOffset = cur + 1;
                }
                offset = endOffset;
                name = sb.ToString();
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (cur + 1 >= packet.Length)
                {
                    name = string.Empty;
                    return false;
                }

                int ptr = ((len & 0x3F) << 8) | packet[cur + 1];
                if (!jumped)
                {
                    endOffset = cur + 2;
                    jumped = true;
                }

                cur = ptr;
                if (++jumps > 32)
                {
                    name = string.Empty;
                    return false;
                }
                continue;
            }

            if ((len & 0xC0) != 0 || cur + 1 + len > packet.Length)
            {
                name = string.Empty;
                return false;
            }

            if (sb.Length > 0)
            {
                sb.Append('.');
            }

            sb.Append(Encoding.ASCII.GetString(packet.Slice(cur + 1, len)));
            cur += 1 + len;
        }

        name = string.Empty;
        return false;
    }
}
