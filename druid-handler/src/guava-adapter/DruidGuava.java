/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.jar.JarFile;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;

/**
 * Adapt the Guava 16 call sites in Druid 0.17.1 before tests and shading.
 * Only changed classes go into the project output. Original dependencies stay untouched.
 */
public final class DruidGuava extends ClassVisitor {
  private static final String BASE = "com/google/common/base/";
  private static final String CONCURRENT = "com/google/common/util/concurrent/";
  private static final String FUTURE = "L" + CONCURRENT + "ListenableFuture;";
  private static final String EXECUTOR = "Ljava/util/concurrent/Executor;";
  private int changes;

  private DruidGuava(ClassWriter writer) {
    super(Opcodes.ASM9, new ClassRemapper(writer, new Remapper(Opcodes.ASM9) {
      @Override
      public String map(String type) {
        return type.equals(BASE + "Objects$ToStringHelper") ? BASE + "MoreObjects$ToStringHelper" : type;
      }
    }));
  }

  @Override
  public MethodVisitor visitMethod(int access, String name, String desc, String signature, String[] exceptions) {
    return new MethodVisitor(api, super.visitMethod(access, name, desc, signature, exceptions)) {
      @Override
      public void visitFieldInsn(int opcode, String owner, String field, String descriptor) {
        if (opcode == Opcodes.GETSTATIC && owner.equals(BASE + "CharMatcher") && field.equals("BREAKING_WHITESPACE")) {
          super.visitMethodInsn(Opcodes.INVOKESTATIC, owner, "breakingWhitespace", "()" + descriptor, false);
          changes++;
        } else {
          super.visitFieldInsn(opcode, owner, field, descriptor);
        }
      }

      @Override
      public void visitMethodInsn(int opcode, String owner, String method, String descriptor, boolean itf) {
        if (owner.equals(BASE + "Objects") && method.equals("toStringHelper")) {
          owner = BASE + "MoreObjects";
          changes++;
        } else if (owner.equals("com/google/common/net/HostAndPort") && method.equals("getHostText")) {
          method = "getHost";
          changes++;
        } else if (owner.equals(CONCURRENT + "Futures") && (
            method.equals("addCallback") && descriptor.equals("(" + FUTURE + "L" + CONCURRENT + "FutureCallback;)V")
            || method.equals("transform") && descriptor.equals("(" + FUTURE + "L" + BASE + "Function;)" + FUTURE))) {
          // Guava 16's two-argument overloads used a direct executor.
          super.visitMethodInsn(Opcodes.INVOKESTATIC, CONCURRENT + "MoreExecutors",
              "directExecutor", "()" + EXECUTOR, false);
          descriptor = descriptor.replace(")", EXECUTOR + ")");
          changes++;
        }
        super.visitMethodInsn(opcode, owner, method, descriptor, itf);
      }
    };
  }

  public static void main(String[] args) throws Exception {
    if (!"0.17.1".equals(args[0])) {
      throw new IllegalStateException("Recheck Guava compatibility before upgrading Druid " + args[0]);
    }
    Path output = Path.of(args[1]).toAbsolutePath().normalize();
    int total = 0;
    for (String file : args[2].split(Pattern.quote(File.pathSeparator))) {
      Path path = Path.of(file);
      if (!path.getFileName().toString().matches("druid-.*-0[.]17[.]1[.]jar")) {
        continue;
      }
      int calls = 0;
      try (JarFile jar = new JarFile(file)) {
        for (var entry : Collections.list(jar.entries())) {
          String name = entry.getName();
          if (!name.startsWith("org/apache/druid/") || !name.endsWith(".class")) {
            continue;
          }
          ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
          DruidGuava adapter = new DruidGuava(writer);
          try (var in = jar.getInputStream(entry)) {
            new ClassReader(in).accept(adapter, 0);
          }
          if (adapter.changes > 0) {
            Path target = output.resolve(name).normalize();
            if (!target.startsWith(output)) {
              throw new IllegalArgumentException(name);
            }
            Files.createDirectories(target.getParent());
            Files.write(target, writer.toByteArray());
            calls += adapter.changes;
          }
        }
      }
      System.out.println("Druid/Guava: " + path.getFileName() + " calls adapted: " + calls);
      total += calls;
    }
    if (total != Integer.parseInt(args[3])) {
      throw new IllegalStateException("Expected " + args[3] + " Guava call sites, found " + total);
    }
    System.out.println("Druid/Guava total: " + total);
  }
}
