// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present icedland and contributors

#if DECODER && INSTR_INFO
namespace Iced.Intel.BlockGraph {
	/// <summary>
	/// Packed 2-bit-per-byte state map. Every byte offset of a region owns its own 2-bit field
	/// (16 fields per 32-bit word), so a 16 MiB region costs exactly 4 MiB regardless of block
	/// density — no dictionaries, no per-block heap objects, no input-sized work queues.
	/// </summary>
	internal static class BlockStateMap {
		public const byte Undiscovered = 0;
		public const byte Pending = 1;
		public const byte Done = 2;
		public const byte Error = 3;

		[System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
		public static byte Get(uint[] map, int offset) {
			int wordIndex = offset >> 4;
			int shift = (offset & 15) << 1;
			return (byte)((map[wordIndex] >> shift) & 3u);
		}

		[System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
		public static void Set(uint[] map, int offset, byte state) {
			int wordIndex = offset >> 4;
			int shift = (offset & 15) << 1;
			map[wordIndex] = (map[wordIndex] & ~(3u << shift)) | ((uint)state << shift);
		}

		/// <summary>
		/// Finds the first offset at or after <paramref name="startOffset"/> whose state is
		/// <see cref="Pending"/>. A Pending field (<c>01</c>) has its low bit set and its high
		/// bit clear, detected with <c>w &amp; ~(w &gt;&gt; 1) &amp; 0x55555555</c>.
		/// </summary>
		/// <returns>The pending offset, or <paramref name="length"/> when none exists</returns>
		public static int FindPending(uint[] map, int length, int startOffset) {
			int wordIndex = startOffset >> 4;
			if (wordIndex >= map.Length)
				return length;
			int firstField = startOffset & 15;
			uint firstMask = firstField == 0 ? 0xFFFFFFFFu : 0xFFFFFFFFu << (firstField << 1);
			for (; wordIndex < map.Length; wordIndex++, firstMask = 0xFFFFFFFFu) {
				uint word = map[wordIndex] & firstMask;
				uint pendingLow = word & ~(word >> 1) & 0x55555555u;
				if (pendingLow != 0) {
					int field = BitScanner.TrailingZeroCount(pendingLow) >> 1;
					int offset = (wordIndex << 4) + field;
					return offset >= length ? length : offset;
				}
			}
			return length;
		}
	}

	/// <summary>Bit scanning helpers that don't rely on <c>System.Numerics.BitOperations</c> (net45).</summary>
	internal static class BitScanner {
		public static int TrailingZeroCount(uint value) {
			if (value == 0)
				return 32;
			int count = 0;
			if ((value & 0xFFFFu) == 0) { count += 16; value >>= 16; }
			if ((value & 0xFFu) == 0) { count += 8; value >>= 8; }
			if ((value & 0xFu) == 0) { count += 4; value >>= 4; }
			if ((value & 0x3u) == 0) { count += 2; value >>= 2; }
			if ((value & 0x1u) == 0) { count += 1; }
			return count;
		}
	}
}
#endif
