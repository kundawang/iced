// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

#if DECODER && INSTR_INFO
using System;
using System.Collections.Generic;
using System.IO;

namespace Iced.Intel.BlockGraph {
	/// <summary>
	/// An opaque, serializable snapshot of a <see cref="BlockGraphScanner"/>'s progress. It contains
	/// the complete scheduling state (which byte offsets are block starts, which blocks have
	/// already been reported and where the next scan resumes), so resuming from a checkpoint
	/// never reports a block twice and never rescans a finished block.
	/// </summary>
	public sealed class BlockGraphCheckpoint {
		internal const byte CurrentVersion = 1;

		internal sealed class RegionState {
			public readonly uint[] Map;
			public uint SweepCursor;
			public bool Drained;
			public List<int>? TruncatedOffsets;
			public RegionState(int length) {
				Map = new uint[((uint)length + 15u) / 16u];
				SweepCursor = 0;
			}
			public RegionState(uint[] map, uint sweepCursor, bool drained, List<int>? truncatedOffsets) {
				Map = map;
				SweepCursor = sweepCursor;
				Drained = drained;
				TruncatedOffsets = truncatedOffsets;
			}
		}

		internal readonly RegionState[] Regions;
		internal int CurrentRegion;
		internal long BlocksEmitted;
		internal long CallsReported;
		internal long ErrorBlocks;
		internal long TruncatedBlocks;

		internal BlockGraphCheckpoint(RegionState[] regions) => Regions = regions;

		/// <summary>Number of blocks reported before this checkpoint was taken</summary>
		public long BlockCount => BlocksEmitted;
		/// <summary>Number of call edges reported before this checkpoint was taken</summary>
		public long CallCount => CallsReported;
		/// <summary>Number of blocks ending in a permanent decoder error</summary>
		public long ErrorCount => ErrorBlocks;
		/// <summary>Number of blocks currently stopped on <see cref="DecoderError.NoMoreBytes"/></summary>
		public long TruncatedCount => TruncatedBlocks;
		/// <summary><see langword="true"/> when every region has been fully scanned</summary>
		public bool IsComplete {
			get {
				foreach (var rs in Regions) {
					if (!rs.Drained)
						return false;
				}
				return true;
			}
		}

		/// <summary>
		/// Serializes the checkpoint to <paramref name="stream"/>. The stream stays open.
		/// Checkpoints are self-contained except for the region bytes themselves: on load, the
		/// scanner's regions must have the same count and lengths.
		/// </summary>
		/// <param name="stream">Destination stream</param>
		public void Save(Stream stream) {
			if (stream is null)
				ThrowHelper.ThrowArgumentNullException_value();
			var writer = new BinaryWriter(stream);
			writer.Write(CurrentVersion);
			writer.Write(CurrentRegion);
			writer.Write(BlocksEmitted);
			writer.Write(CallsReported);
			writer.Write(ErrorBlocks);
			writer.Write(TruncatedBlocks);
			writer.Write(Regions.Length);
			for (int i = 0; i < Regions.Length; i++) {
				var rs = Regions[i];
				writer.Write(rs.Map.Length);
				for (int j = 0; j < rs.Map.Length; j++)
					writer.Write(rs.Map[j]);
				writer.Write(rs.SweepCursor);
				writer.Write(rs.Drained);
				var trunc = rs.TruncatedOffsets;
				writer.Write(trunc is null ? 0 : trunc.Count);
				if (trunc is not null) {
					foreach (int offset in trunc)
						writer.Write(offset);
				}
			}
			writer.Flush();
		}

		/// <summary>
		/// Loads a checkpoint previously written by <see cref="Save(Stream)"/>.
		/// </summary>
		/// <param name="stream">Source stream</param>
		/// <param name="regionLengths">Lengths of the regions the scanning scanner was created with, in order</param>
		/// <returns></returns>
		public static BlockGraphCheckpoint Load(Stream stream, IReadOnlyList<int> regionLengths) {
			if (stream is null)
				ThrowHelper.ThrowArgumentNullException_value();
			if (regionLengths is null)
				ThrowHelper.ThrowArgumentNullException_value();
			var reader = new BinaryReader(stream);
			byte version = reader.ReadByte();
			if (version != CurrentVersion)
				throw new InvalidDataException("Unsupported block graph checkpoint version: " + version);
			int currentRegion = reader.ReadInt32();
			long blocksEmitted = reader.ReadInt64();
			long callsReported = reader.ReadInt64();
			long errorBlocks = reader.ReadInt64();
			long truncatedBlocks = reader.ReadInt64();
			int regionCount = reader.ReadInt32();
			if (regionCount != regionLengths.Count)
				throw new InvalidDataException("Checkpoint region count does not match the supplied regions");
			var states = new RegionState[regionCount];
			for (int i = 0; i < regionCount; i++) {
				int mapWords = reader.ReadInt32();
				int expectedWords = (int)(((uint)regionLengths[i] + 15u) / 16u);
				if (mapWords != expectedWords)
					throw new InvalidDataException("Checkpoint region " + i + " has an unexpected map size");
				var map = new uint[mapWords];
				for (int j = 0; j < mapWords; j++)
					map[j] = reader.ReadUInt32();
				uint cursor = reader.ReadUInt32();
				bool drained = reader.ReadBoolean();
				int truncCount = reader.ReadInt32();
				if (truncCount < 0 || truncCount > regionLengths[i])
					throw new InvalidDataException("Checkpoint region " + i + " has an invalid truncation list");
				List<int>? trunc = truncCount == 0 ? null : new List<int>(truncCount);
				for (int j = 0; j < truncCount; j++) {
					int offset = reader.ReadInt32();
					if ((uint)offset >= (uint)regionLengths[i])
						throw new InvalidDataException("Checkpoint region " + i + " has an out-of-range truncated offset");
					trunc?.Add(offset);
				}
				states[i] = new RegionState(map, cursor, drained, trunc);
			}
			if ((uint)currentRegion > (uint)regionCount)
				throw new InvalidDataException("Checkpoint has an invalid current region index");
			return new BlockGraphCheckpoint(states) {
				CurrentRegion = currentRegion,
				BlocksEmitted = blocksEmitted,
				CallsReported = callsReported,
				ErrorBlocks = errorBlocks,
				TruncatedBlocks = truncatedBlocks,
			};
		}
	}
}
#endif
