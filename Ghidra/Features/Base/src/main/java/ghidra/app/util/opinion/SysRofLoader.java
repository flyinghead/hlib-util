/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.opinion;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.format.sysrof.SysRofException;
import ghidra.app.util.bin.format.sysrof.SysRofFileHeader;
import ghidra.app.util.bin.format.sysrof.SysRofModuleHeader;
import ghidra.app.util.bin.format.sysrof.SysRofObjectData;
import ghidra.app.util.bin.format.sysrof.SysRofRelocation;
import ghidra.app.util.bin.format.sysrof.SysRofSectionHeader;
import ghidra.app.util.bin.format.sysrof.SysRofSymbol;
import ghidra.app.util.bin.format.sysrof.SysRofUnitHeader;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.store.LockException;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation.Status;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

public class SysRofLoader extends AbstractLibrarySupportLoader {

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> loadSpecs = new ArrayList<>();

		// Efficient check to fail fast
		if (provider.length() < SysRofFileHeader.MIN_SIZE)
			return loadSpecs;

		try {
			new SysRofFileHeader(provider);
			loadSpecs.add(new LoadSpec(this, 0, new LanguageCompilerSpecPair("SuperH4:LE:32:nodouble", "default"), true));
			loadSpecs.add(new LoadSpec(this, 0, new LanguageCompilerSpecPair("SuperH4:LE:32:default", "default"), false));
		}
		catch (SysRofException e) {
		}
		return loadSpecs;
	}

	@Override
	public String getName() {
		return "SH4 SysRof";
	}

	@Override
	protected void load(ByteProvider provider, LoadSpec loadSpec, List<Option> options, Program program,
			TaskMonitor monitor, MessageLog log) throws CancelledException, IOException
	{
		FileBytes fileBytes = MemoryBlockUtils.createFileBytes(program, provider, monitor);
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();

		int id = program.startTransaction("loading program from SysRof");
		boolean success = false;
		try {
			SysRofFileHeader header = new SysRofFileHeader(provider);
			header.parse(log);
			if (monitor.isCancelled())
				return;
			
			Address imageBaseAddr = null;
			int maxAddr = 0x10000;
			for (SysRofModuleHeader module : header.getModules())
			{
				if (monitor.isCancelled())
					break;
				for (SysRofUnitHeader unit : module.getUnits())
				{
					if (monitor.isCancelled())
						break;
					for (SysRofSectionHeader section : unit.getSections())
					{
						if (monitor.isCancelled())
							break;
						if (section.getAddress() == 0)
						{
							// Relocate section
							int startAddr = (((maxAddr - 1) >> 5) + 1) << 5;
							section.relocate(startAddr);
							for (SysRofSymbol symbol : unit.getExtDefs().getSymbols())
								if (symbol.getSection() == section.getIndex())
									symbol.relocate(startAddr);
							for (SysRofRelocation reloc : section.getRelocs())
								reloc.relocate(startAddr);
						}
						
						int endAddr = section.getAddress() + section.getLength();
						if (endAddr > maxAddr)
							maxAddr = endAddr;
						MemoryBlock block = null;
						Address sectionAddr = space.getAddress(section.getAddress());
						String comment = "PhysAddr:0x" + Integer.toHexString(section.getAddress()) + " " +
								"Size:0x" + Integer.toHexString(section.getLength());
						if (section.getLength() == 0 || !(section.isCode() || section.isData())) {
							log.appendMsg("Empty Section, Created Symbol: " + section.getName());
							// don't create a block, but record the section to get at the address!
							block = program.getMemory().getBlock(sectionAddr);
							try {
								program.getSymbolTable()
										.createLabel(sectionAddr, section.getName(), SourceType.IMPORTED);
								// TODO: sectionSize somewhere for case where flags==0 ?
							}
							catch (InvalidInputException e) {
								// unexpected
							}
						}
						else if (!section.isInitialized()) {
							block = MemoryBlockUtils.createUninitializedBlock(program, false, section.getName(),
								sectionAddr, section.getLength(), comment,
								null/*source*/, section.isReadable(), section.isWritable(),
								section.isExecutable(), log);
							if (block != null) {
								log.appendMsg("Created Uninitialized Block: " + section + " @ " + sectionAddr);
							}
						}
						else {
							if (section.getObjects().isEmpty())
							{
								block = MemoryBlockUtils.createInitializedBlock(program, false,
										section.getName(), sectionAddr, section.getLength(), comment, null, section.isReadable(),
										section.isWritable(), section.isExecutable(), log);
								if (block != null) {
									log.appendMsg("Created Zero-initialized Block: " + section + " @ " + sectionAddr);
									comment = null;
								}
							}
							else
							{
								for (SysRofObjectData object : section.getObjects())
								{
									block = createInitializedBlock(program, fileBytes, monitor, log,
										object, (int)object.getDataLen(), section, comment);
									if (block != null) {
										log.appendMsg("Created Initialized Block: " + object + " @ " + object.getAddress());
										comment = null;
									}
								}
							}
						}
					}
					for (SysRofSymbol symbol : unit.getExtDefs().getSymbols())
					{
						if (symbol.isAddress())
						{
							log.appendMsg(symbol.getName() + " (" + symbol.getType() + ") " + Integer.toHexString(symbol.getValue()));

							Address addr = space.getAddress(symbol.getValue());
							String name = symbol.getName();
							name = SymbolUtilities.replaceInvalidChars(name, true);
							if (program.getSymbolTable().getGlobalSymbol(name, addr) == null)
							{
								try {
									program.getSymbolTable().createLabel(addr, name, SourceType.IMPORTED);
								}
								catch (Exception e) {
									log.appendMsg("Unable to create symbol: " + e.getMessage());
								}
							}
							// the Hitachi assembler doesn't create function symbols, only data
							if (symbol.isFunction() || unit.isAssemblyModule())
							{
								program.getSymbolTable().addExternalEntryPoint(addr);
								markAsFunction(program, name, addr);
							}
						}
					}
				}
				// Image base
				if (module.getAddress() != 0)
				{
					Address moduleAddr = space.getAddress(module.getAddress());
					if (imageBaseAddr == null)
						imageBaseAddr = moduleAddr;
					else if (moduleAddr.compareTo(imageBaseAddr) < 0)
						imageBaseAddr = moduleAddr;
				}
			}
			processRelocations(header, program, monitor, log);
			try {
				if (imageBaseAddr != null) {
					program.setImageBase(imageBaseAddr, true);
				}
				else {
					program.setImageBase(space.getAddress(0), true);
				}
			} catch (LockException e) {
				log.appendMsg("Failed to set image base");
				log.appendException(e);
			}

			success = true;
		}
		catch (SysRofException e) {
			throw new IOException(e);
		}
		catch (AddressOverflowException e) {
			throw new IOException(e);
		}
		finally {
			program.endTransaction(id, success);
		}
	}

	private MemoryBlock createInitializedBlock(Program program,
			FileBytes fileBytes, TaskMonitor monitor, MessageLog log,
			SysRofObjectData object, final int objectSize,
			SysRofSectionHeader section, String comment) throws AddressOverflowException, IOException
	{
		if (objectSize == 0)
			return null;
		String name = section.getName();
		MemoryBlock block = null;
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		try {
			block = MemoryBlockUtils.createInitializedBlock(program, false, name,
				space.getAddress(object.getAddress()), fileBytes, object.getDataOffset(), objectSize, comment,
				null/*source*/, section.isReadable(), section.isWritable(),
				section.isExecutable(), log);
		}
		catch (RuntimeException e) {
			log.appendMsg(
				"Unable to create non-loaded block " + section + ". No memory block was created.");
			log.appendException(e);
		}
		return block;
	}
	
	private void processRelocations(SysRofFileHeader file, Program program, TaskMonitor monitor, MessageLog log)
	{
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		for (SysRofModuleHeader module : file.getModules())
		{
			for (SysRofUnitHeader unit : module.getUnits())
			{
				for (SysRofSectionHeader section : unit.getSections())
				{
					for (SysRofRelocation reloc : section.getRelocs())
					{
						if (monitor.isCancelled())
							return;
						if (reloc.getOperator() == SysRofRelocation.OP_EXT_REF)
						{
							if (reloc.getSymbol() >= unit.getExtRefs().getNames().size()) {
								log.appendMsg("ERROR: Skipping invalid relocation: " + reloc);
							}
							else {
								String name = unit.getExtRefs().getNames().get(reloc.getSymbol());
								log.appendMsg("Symbol " + reloc.getSymbol() + " is " + name);
								Address addr = space.getAddress(reloc.getAddress());
								try {
									int orig = program.getMemory().getInt(addr);
									if (orig != 0)
										name += "_" + Integer.toHexString(orig);
									name = SymbolUtilities.replaceInvalidChars(name, true);
									if (program.getSymbolTable().getGlobalSymbol(name, addr) == null)
									{
										try {
											program.getSymbolTable().createLabel(addr, name, SourceType.IMPORTED);
										}
										catch (Exception e) {
											log.appendMsg("Unable to create symbol: " + e.getMessage());
										}
									}
								}
								catch (MemoryAccessException e) {
									log.appendMsg(String.format(
										"Error accessing memory at address %s.  Relocation failed.", addr));
								}
							}
						}
						else if (reloc.getOperator() == SysRofRelocation.OP_SEC_REF)
						{
							if (reloc.getSection() >= unit.getSections().size())
								log.appendMsg("Invalid section number " + reloc.getSection());
							else
							{
								SysRofSectionHeader otherSection = unit.getSections().get(reloc.getSection());
								if (otherSection.getRelocationOffset() != 0)
								{
									Address address = space.getAddress(reloc.getAddress());
									try {
										byte origBytes[] = new byte[4];
										program.getMemory().getBytes(address, origBytes);
										int orig = program.getMemory().getInt(address);
										program.getMemory().setInt(address, orig
												+ otherSection.getRelocationOffset());
	
										program.getRelocationTable()
											.add(address, Status.UNKNOWN, 0,
													new long[] { reloc.getSection() }, origBytes,
													"<null>");
									}
									catch (MemoryAccessException e) {
										log.appendMsg(String.format(
											"Error accessing memory at address %s.  Relocation failed.", address));
									}
								}
							}
						}
					}
				}
			}
		}
	}
}
