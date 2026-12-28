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
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.apache.hive.pig;

import java.util.Collections;
import java.util.List;

import org.apache.avro.Schema;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.mapreduce.Job;
import org.apache.pig.LoadPushDown.RequiredField;
import org.apache.pig.ResourceSchema;
import org.apache.pig.builtin.JsonMetadata;
import org.apache.pig.data.DataType;
import org.apache.pig.impl.util.avro.AvroStorageSchemaConversionUtilities;
import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class TestPigRuntime {
  @Rule
  public TemporaryFolder folder = new TemporaryFolder();

  @Test
  public void testSinglePigAndNoLegacyMapper() throws Exception {
    ClassLoader loader = ResourceSchema.class.getClassLoader();
    Assert.assertEquals(1, Collections.list(loader.getResources("org/apache/pig/ResourceSchema.class")).size());
    Assert.assertNull(loader.getResource("org/codehaus/jackson/map/ObjectMapper.class"));
    Assert.assertNull(loader.getResource("org/codehaus/jackson/JsonFactory.class"));
  }

  @Test
  public void testMetadataRoundTrip() throws Exception {
    ResourceSchema schema = new ResourceSchema().setFields(new ResourceSchema.ResourceFieldSchema[] {
        new ResourceSchema.ResourceFieldSchema().setName("label").setType(DataType.CHARARRAY),
        new ResourceSchema.ResourceFieldSchema().setName("amount").setType(DataType.LONG)
    });
    String path = folder.newFolder().toURI().toString();
    Job job = Job.getInstance(new Configuration());
    new JsonMetadata().storeSchema(schema, path, job);
    Assert.assertEquals(schema.toString(), new JsonMetadata().getSchema(path, job).toString());
  }

  @Test
  public void testAvroProjection() throws Exception {
    Schema schema = new Schema.Parser().parse("""
        {"name":"A","type":"record","fields":[
          {"name":"count","type":"int","default":42},
          {"name":"text","type":"string"},
          {"name":"omit","type":"long"}]}
        """);
    Schema projected = AvroStorageSchemaConversionUtilities.newSchemaFromRequiredFieldList(schema,
        List.of(new RequiredField("count", 0, null, DataType.INTEGER),
                new RequiredField("text", 1, null, DataType.CHARARRAY)));
    Assert.assertEquals(42, projected.getField("count").defaultVal());
    Assert.assertFalse(projected.getField("text").hasDefaultValue());
    Assert.assertNull(projected.getField("omit"));
  }
}
